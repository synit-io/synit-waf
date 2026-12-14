package main

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/caddyserver/certmagic"
	"github.com/synit-io/synit-waf/internal/waf"
)

func TestConfigureACMERecordsAgreementAndStaging(t *testing.T) {
	previous := certmagic.DefaultACME
	defer func() { certmagic.DefaultACME = previous }()

	var cfg waf.AppConfig
	cfg.GlobalSettings.ACME.Email = "ops@example.com"
	cfg.GlobalSettings.ACME.AgreeTOS = true
	cfg.GlobalSettings.ACME.Staging = true
	configureACME(cfg)

	// Without Agreed, certmagic prompts on stdin during account registration.
	if !certmagic.DefaultACME.Agreed {
		t.Fatal("expected the subscriber agreement to be recorded")
	}
	if certmagic.DefaultACME.Email != "ops@example.com" || certmagic.DefaultACME.CA != certmagic.LetsEncryptStagingCA {
		t.Fatalf("unexpected ACME defaults: %+v", certmagic.DefaultACME)
	}
}

func TestACMEHTTPHandlerRedirectsOnlyTenantHosts(t *testing.T) {
	isTenant := func(host string) bool { return host == "api.example.com" }
	handler := acmeHTTPHandler(certmagic.New(certmagic.NewCache(certmagic.CacheOptions{
		GetConfigForCert: func(certmagic.Certificate) (*certmagic.Config, error) { return &certmagic.Config{}, nil },
	}), certmagic.Config{}), isTenant)

	req := httptest.NewRequest(http.MethodGet, "http://api.example.com:80/path?x=1", nil)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusPermanentRedirect || w.Header().Get("Location") != "https://api.example.com/path?x=1" {
		t.Fatalf("expected an HTTPS redirect, got %d %q", w.Code, w.Header().Get("Location"))
	}

	// An unknown Host must not be reflected into a redirect target.
	req = httptest.NewRequest(http.MethodGet, "http://evil.example/path", nil)
	req.Host = "evil.example"
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusNotFound || w.Header().Get("Location") != "" {
		t.Fatalf("expected an unknown host to get 404 without Location, got %d %q", w.Code, w.Header().Get("Location"))
	}
}

func TestValidateListeners(t *testing.T) {
	for _, tc := range []struct {
		public, admin string
		acme, valid   bool
	}{
		{"127.0.0.1:9090", "127.0.0.1:9090", false, false},
		{":9090", "127.0.0.1:9090", false, false},
		{"bad", "127.0.0.1:9090", false, false},
		{":8080", ":65536", false, false},
		{"[::1]:9090", "[0:0:0:0:0:0:0:1]:9090", false, false},
		{"[::ffff:127.0.0.1]:9090", "127.0.0.1:9090", false, false},
		{"127.0.0.2:9090", "127.0.0.1:9090", false, true},
		{"[:::]:8080", ":9090", false, false},
		{":8080", "[2001:db8:::1]:9090", false, false},
		{"[example.com]:8080", ":9090", false, false},
		{"[::1]:8080", "[0:0:0:0:0:0:0:1]:9090", false, true},
		{"example.invalid:8080", ":9090", false, true},
		{"bad", ":9090", true, true},
		{"ignored", "127.0.0.1:443", true, false},
		{":80", "127.0.0.1:9090", false, true},
	} {
		var cfg waf.AppConfig
		cfg.GlobalSettings.AdminAddress = tc.admin
		cfg.GlobalSettings.ACME.Enabled = tc.acme
		if err := validateListeners(cfg, tc.public); (err == nil) != tc.valid {
			t.Errorf("%+v: %v", tc, err)
		}
	}
}
