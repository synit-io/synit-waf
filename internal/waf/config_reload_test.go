package waf

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
)

func writeReloadConfig(t *testing.T, dir, upstreamURL, global, customRules string) string {
	t.Helper()
	path := filepath.Join(dir, "config.yml")
	content := fmt.Sprintf(`global_settings:
  request_body_limit: 1024
%s
tenants:
  "api.example.com":
    upstreams:
      - url: %q
    security:
      waf_enabled: true
      paranoia_level: 1
      custom_rules: |
        %s
`, global, upstreamURL, customRules)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	return path
}

func TestReloadRejectsUnknownYAMLField(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer upstream.Close()
	dir := t.TempDir()
	path := writeReloadConfig(t, dir, upstream.URL, "  unknown_security_setting: true", "SecRuleEngine On")

	h := NewProxyHandler(NewWAFRegistry())
	if err := h.registry.Reload(path, h); err == nil {
		t.Fatal("expected unknown YAML field to be rejected")
	}
}

func TestReloadRejectsInvalidShard(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer upstream.Close()
	dir := t.TempDir()
	path := writeReloadConfig(t, dir, upstream.URL, "", "SecRuleEngine On")
	shardDir := filepath.Join(dir, "tenants.d")
	if err := os.Mkdir(shardDir, 0o700); err != nil {
		t.Fatalf("create shard directory: %v", err)
	}
	if err := os.WriteFile(filepath.Join(shardDir, "broken.yml"), []byte("tenants: ["), 0o600); err != nil {
		t.Fatalf("write shard: %v", err)
	}

	h := NewProxyHandler(NewWAFRegistry())
	if err := h.registry.Reload(path, h); err == nil {
		t.Fatal("expected invalid shard to reject reload")
	}
}

func TestReloadAppliesEnvironmentOverrides(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer upstream.Close()
	t.Setenv("WAF_GLOBAL_RESPONSE_BUFFER_LIMIT", "2048")
	dir := t.TempDir()
	path := writeReloadConfig(t, dir, upstream.URL, "", "SecRuleEngine On")

	h := NewProxyHandler(NewWAFRegistry())
	if err := h.registry.Reload(path, h); err != nil {
		t.Fatalf("reload: %v", err)
	}
	if got := h.requestBodyLimit.Load(); got != 2048 {
		t.Fatalf("expected environment override 2048, got %d", got)
	}
}

func TestLoadConfigResolvesLLMSidecarTokenEnvironment(t *testing.T) {
	t.Setenv("TEST_LLM_TOKEN", "secret-token")
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yml")
	content := `tenants:
  "api.example.com":
    upstreams:
      - url: "http://localhost:8080"
    security:
      waf_enabled: false
      llm_protection:
        enabled: true
        mode: "ml"
        sidecar_url: "http://localhost:5001/v1/detect"
        sidecar_token_env: "TEST_LLM_TOKEN"
`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	if got := cfg.Tenants["api.example.com"].Security.LLMProtection.SidecarToken; got != "secret-token" {
		t.Fatalf("expected resolved token, got %q", got)
	}
}

func TestFailedReloadDoesNotMutateRuntime(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer upstream.Close()
	dir := t.TempDir()
	path := writeReloadConfig(t, dir, upstream.URL, "  global_rate_limit:\n    requests_per_minute: 60\n    burst: 1", "SecRuleEngine On")

	h := NewProxyHandler(NewWAFRegistry())
	if err := h.registry.Reload(path, h); err != nil {
		t.Fatalf("initial reload: %v", err)
	}
	originalLimiter := h.globalLimiter.Load()

	writeReloadConfig(t, dir, upstream.URL, "  global_rate_limit:\n    requests_per_minute: 120\n    burst: 2", `SecRule BROKEN`)
	if err := h.registry.Reload(path, h); err == nil {
		t.Fatal("expected invalid WAF rules to reject reload")
	}
	if h.globalLimiter.Load() != originalLimiter {
		t.Fatal("failed reload replaced active global limiter")
	}
}

func TestReloadReusesUnchangedCoordinatorLeader(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer upstream.Close()
	caFile, certFile, keyFile := writeCoordinatorTestCertificates(t)
	dir := t.TempDir()
	global := fmt.Sprintf(`  coordinator:
    enabled: true
    role: leader
    address: "127.0.0.1:0"
    secret: "test-secret"
    tls:
      ca_file: %q
      cert_file: %q
      key_file: %q`, caFile, certFile, keyFile)
	path := writeReloadConfig(t, dir, upstream.URL, global, "SecRuleEngine On")

	registry := NewWAFRegistry()
	h := NewProxyHandler(registry)
	t.Cleanup(func() { _ = h.Close() })
	if err := registry.Reload(path, h); err != nil {
		t.Fatalf("initial reload: %v", err)
	}
	first := h.coordinator.Load()
	if first == nil {
		t.Fatal("expected coordinator after initial reload")
	}
	if err := registry.Reload(path, h); err != nil {
		t.Fatalf("unchanged reload: %v", err)
	}
	if got := h.coordinator.Load(); got != first {
		t.Fatal("expected unchanged coordinator to be reused")
	}
}

type reloadReader struct {
	io.Reader
	reload func()
}

func (r *reloadReader) Read(p []byte) (int, error) {
	if r.reload != nil {
		r.reload()
		r.reload = nil
	}
	return r.Reader.Read(p)
}

func TestReloadKeepsRequestUpstream(t *testing.T) {
	server := func(name string) *httptest.Server {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = fmt.Fprint(w, name) }))
		t.Cleanup(s.Close)
		return s
	}
	old, next := server("old"), server("new")
	h := NewProxyHandler(NewWAFRegistry())
	defer func() { _ = h.Close() }()
	dir := t.TempDir()
	load := func(url string) {
		path := writeReloadConfig(t, dir, url, "", "SecRuleEngine On")
		if err := h.registry.Reload(path, h); err != nil {
			t.Fatal(err)
		}
	}
	load(old.URL)
	body := &reloadReader{strings.NewReader("x"), func() { load(next.URL) }}
	req := httptest.NewRequest(http.MethodPost, "http://api.example.com/", body)
	req.ContentLength = 1
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if body.reload != nil || w.Body.String() != "old" {
		t.Fatalf("in-flight request: %d %q", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "http://api.example.com/", nil))
	if w.Body.String() != "new" {
		t.Fatalf("next request: %q", w.Body.String())
	}
}

func TestReloadRetriesCertificateRegistration(t *testing.T) {
	upstream := httptest.NewServer(http.NotFoundHandler())
	defer upstream.Close()
	dir := t.TempDir()
	h := NewProxyHandler(NewWAFRegistry())
	defer func() { _ = h.Close() }()
	r := h.registry
	reload := func(hosts ...string) {
		var tenants string
		for _, domain := range hosts {
			tenants += wafTenantYAML(domain, upstream.URL, "SecRuleEngine On")
		}
		path := writeTenantsConfig(t, dir, "  acme: {enabled: true, email: ops@example.com, agree_tos: true}", tenants)
		if err := r.Reload(path, h); err != nil {
			t.Fatal(err)
		}
	}
	reload("old.example.com")
	var failed, successful atomic.Int32
	release := make(chan struct{})
	removed := make(chan struct{})
	r.SetDomainManager(t.Context(), func(ctx context.Context, domains []string) error {
		switch domains[0] {
		case "remove.example.com":
			<-ctx.Done()
			close(removed)
			return ctx.Err()
		case "new.example.com":
			if failed.Add(1) == 1 {
				select {
				case <-release:
					return fmt.Errorf("temporary failure")
				case <-ctx.Done():
					return ctx.Err()
				}
			}
		case "ready.example.com":
			successful.Add(1)
		default:
			t.Errorf("unexpected registration: %v", domains)
		}
		return nil
	})
	reload("ready.example.com", "new.example.com", "remove.example.com")
	close(release)
	wait := func(count int) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			r.reloadMu.Lock()
			pending := len(r.pendingDomains)
			job := r.pendingDomains["new.example.com"]
			ok := pending == count && (job == nil || job.failed)
			r.reloadMu.Unlock()
			if ok {
				return
			}
			time.Sleep(time.Millisecond)
		}
		t.Fatalf("expected %d pending registrations", count)
	}
	wait(2)
	reload("ready.example.com", "new.example.com")
	wait(0)
	select {
	case <-removed:
	case <-time.After(5 * time.Second):
		t.Fatal("removed domain still active")
	}
	reload("ready.example.com", "new.example.com")
	if failed.Load() != 2 || successful.Load() != 1 {
		t.Fatal("retried the wrong domains")
	}
}

func TestExplicitACMEAgreement(t *testing.T) {
	for _, key := range []string{"WAF_GLOBAL_ACME_EMAIL", "WAF_GLOBAL_ACME_AGREE_TOS", "WAF_GLOBAL_ACME_ENABLED"} {
		t.Setenv(key, "")
	}
	for _, consent := range []string{"", ", agree_tos: false", ", agree_tos: true"} {
		path := writeReloadConfig(t, t.TempDir(), "http://127.0.0.1:8080", "  acme: {enabled: true, email: ops@example.com"+consent+"}", "SecRuleEngine On")
		cfg, err := LoadConfig(path)
		if consent == ", agree_tos: true" {
			if err != nil || cfg.GlobalSettings.ACME.Email != "ops@example.com" {
				t.Fatalf("explicit consent: %v", err)
			}
		} else if err == nil || !strings.Contains(err.Error(), "agree_tos") {
			t.Fatalf("missing consent: %v", err)
		}
	}
}

func TestValidateRuntimeLocalAssets(t *testing.T) {
	for _, tc := range []struct {
		name, rule string
		valid      bool
	}{
		{"valid", "SecRuleEngine On", true},
		{"invalid", "InvalidDirective example", false},
		{"missing include", "Include absent.conf", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := writeReloadConfig(t, dir, "http://127.0.0.1:1", "  rules_dir: "+dir, tc.rule)
			cfg, err := LoadConfig(path)
			if err != nil {
				t.Fatal(err)
			}
			if err := ValidateRuntime(cfg); (err == nil) != tc.valid {
				t.Fatalf("validation result: %v", err)
			}
		})
	}
}

func TestRuntimePreflightLocalDependencies(t *testing.T) {
	contacted := make(chan struct{}, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		select {
		case contacted <- struct{}{}:
		default:
		}
		w.WriteHeader(200)
	}))
	defer server.Close()
	dir := t.TempDir()
	path := writeReloadConfig(t, dir, server.URL, "", "SecRuleEngine On")
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	tenant := cfg.Tenants["api.example.com"]
	tenant.HealthCheck.Path = "/health"
	tenant.Security.CrowdSecEnabled = new(true)
	cfg.Tenants["api.example.com"] = tenant
	cfg.CrowdSec.APIUrl = server.URL
	if err := ValidateRuntime(cfg); err != nil {
		t.Fatal(err)
	}
	select {
	case <-contacted:
		t.Fatal("offline preflight contacted dependency")
	default:
	}
	tenant.Security.GeoIPEnabled = new(true)
	cfg.Tenants["api.example.com"] = tenant
	cfg.GeoIP.DBPath = path
	if err := ValidateRuntime(cfg); err == nil || !strings.Contains(err.Error(), "GeoIP") {
		t.Fatalf("invalid database: %v", err)
	}
	tenant.Security.GeoIPEnabled = new(false)
	cfg.Tenants["api.example.com"] = tenant
	coord := &cfg.GlobalSettings.Coordinator
	coord.Enabled = true
	coord.Role = "leader"
	coord.TLS.CertFile = filepath.Join(dir, "missing.crt")
	if err := ValidateRuntime(cfg); err == nil || !strings.Contains(err.Error(), "coordinator TLS") {
		t.Fatalf("missing TLS file: %v", err)
	}
}

func TestReloadRetiresPoolAfterResponse(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		close(entered)
		<-release
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "secret")
	}))
	defer upstream.Close()
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()
	next := httptest.NewServer(http.NotFoundHandler())
	defer next.Close()
	dir := t.TempDir()
	h := NewProxyHandler(NewWAFRegistry())
	defer func() { _ = h.Close() }()
	path := writeTenantsConfig(t, dir, "  response_masking_limit: 64", fmt.Sprintf(`  old.example.com:
    upstreams: [{url: %q}]
    security:
      waf_enabled: false
      response_masking: [{pattern: secret, replacement: masked}]
`, upstream.URL))
	if err := h.registry.Reload(path, h); err != nil {
		t.Fatal(err)
	}
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", "http://old.example.com/", nil))
		done <- w
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("request did not reach upstream")
	}
	metricsContainOld := func() bool {
		w := httptest.NewRecorder()
		NewAdminHTTPHandler(h).ServeHTTP(w, httptest.NewRequest("GET", "/metrics", nil))
		return strings.Contains(w.Body.String(), `upstream="`+upstream.URL+`"`)
	}
	// A second generation owns the same labels while the original response drains.
	if err := h.registry.Reload(path, h); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		writeTenantsConfig(t, dir, "  response_masking_limit: 2", wafTenantYAML("new.example.com", next.URL, "SecRuleEngine On"))
		if err := h.registry.Reload(path, h); err != nil {
			t.Fatal(err)
		}
	}
	if !metricsContainOld() {
		t.Fatal("metrics retired while response pending")
	}
	close(release)
	w := <-done
	if w.Code != 200 || w.Body.String() != "masked" {
		t.Fatalf("old response %d %q", w.Code, w.Body.String())
	}
	if metricsContainOld() {
		t.Fatal("removed upstream metric persisted")
	}
	if h.registry.HasTenant("old.example.com") {
		t.Fatal("removed tenant is still routed")
	}
}

func TestRepeatedReloadWhileServing(t *testing.T) {
	first := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "first") }))
	defer first.Close()
	second := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "second") }))
	defer second.Close()
	h := NewProxyHandler(NewWAFRegistry())
	defer func() { _ = h.Close() }()
	dir := t.TempDir()
	load := func(url, name string) {
		path := writeTenantsConfig(t, dir, "", fmt.Sprintf(`  api.example.com:
    upstreams: [{url: %q}]
    security:
      waf_enabled: false
      response_masking: [{pattern: %s, replacement: matched}]
`, url, name))
		if err := h.registry.Reload(path, h); err != nil {
			t.Fatal(err)
		}
	}
	load(first.URL, "first")
	var wg sync.WaitGroup
	defer wg.Wait()
	for range 4 {
		wg.Go(func() {
			for range 25 {
				w := httptest.NewRecorder()
				h.ServeHTTP(w, httptest.NewRequest("GET", "http://api.example.com/", nil))
				if w.Code != 200 || w.Body.String() != "matched" {
					t.Errorf("inconsistent response: %d %q", w.Code, w.Body.String())
					return
				}
			}
		})
	}
	for range 4 {
		load(second.URL, "second")
		load(first.URL, "first")
	}
}

func TestRetiredRequestCannotRefillCaches(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	guard := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/detect" {
			return
		}
		if calls.Add(1) == 1 {
			close(entered)
			select {
			case <-release:
			case <-r.Context().Done():
				return
			}
		} else if r.Header.Get("Authorization") != "Bearer second" {
			t.Error("wrong guard revision")
		}
		_, _ = io.WriteString(w, `{"scores":[0]}`)
	}))
	defer guard.Close()
	h := NewProxyHandler(NewWAFRegistry())
	defer func() { _ = h.Close() }()
	dir := t.TempDir()
	load := func(token string) {
		path := writeTenantsConfig(t, dir, "  allow_insecure_service_urls: true", fmt.Sprintf(`  a.example.com:
    upstreams: [{url: %q}]
    security:
      waf_enabled: false
      llm_protection: {enabled: true, mode: ml, sidecar_url: %q, sidecar_token: %s, timeout: 5s, inspect_paths: ["/chat"]}
`, guard.URL, guard.URL+"/detect", token))
		if err := h.registry.Reload(path, h); err != nil {
			t.Fatal(err)
		}
	}
	load("first")
	old := withRequestInfo(httptest.NewRequest("GET", "/", nil), &requestInfo{cacheRevision: h.cacheRevision})
	old.SetBasicAuth("alice", "fixture")
	send := func() int {
		req := httptest.NewRequest("POST", "http://a.example.com/chat", strings.NewReader("hello"))
		req.Header.Set("Content-Type", "text/plain")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w.Code
	}
	done := make(chan int, 1)
	go func() { done <- send() }()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("guard not called")
	}
	load("second")
	close(release)
	if <-done != 200 || h.llmCache.Len() != 0 {
		t.Fatal("retired response affected active cache")
	}
	for range 2 {
		if status := send(); status != 200 {
			t.Fatalf("current request returned %d", status)
		}
	}
	if calls.Load() != 2 || h.llmCache.Len() != 1 {
		t.Fatal("active score not cached")
	}
	hash, err := bcrypt.GenerateFromPassword([]byte("fixture"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	creds := []BasicAuthCredentials{{User: "alice", Password: string(hash)}}
	if ok, _ := h.checkBasicAuth(old, creds); !ok || h.basicAuthCache.Len() != 0 {
		t.Fatal("retired verification affected active cache")
	}
	current := withRequestInfo(old, &requestInfo{cacheRevision: h.cacheRevision})
	if ok, _ := h.checkBasicAuth(current, creds); !ok || h.basicAuthCache.Len() != 1 {
		t.Fatal("active verification not cached")
	}
}

func TestCandidateHealthStaysPrivate(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(503) }))
	defer server.Close()
	h := NewProxyHandler(NewWAFRegistry())
	defer func() { _ = h.Close() }()
	dir := t.TempDir()
	const active = "active.example.com"
	const added = "added.example.com"
	path := writeTenantsConfig(t, dir, "", wafTenantYAML(active, server.URL, "SecRuleEngine On"))
	if err := h.registry.Reload(path, h); err != nil {
		t.Fatal(err)
	}
	gauge := upstreamHealthy.WithLabelValues(active, server.URL)
	states := map[string]*TenantState{}
	for _, name := range []string{active, added} {
		entry, _, _ := h.registry.Get(active)
		tenant := entry.Tenant
		tenant.HealthCheck.Path = "/down"
		state, err := h.buildTenantState(name, tenant)
		if err != nil {
			t.Fatal(err)
		}
		defer closeTenantStateTransports([]*TenantState{state})
		states[name] = state
	}
	ctx, cancel := context.WithCancel(t.Context())
	h.probeTenantStates(ctx, states)
	cancel()
	w := httptest.NewRecorder()
	NewAdminHTTPHandler(h).ServeHTTP(w, httptest.NewRequest("GET", "/metrics", nil))
	if states[active].upstreams[0].isHealthy.Load() || gaugeValue(t, gauge) != 1 || strings.Contains(w.Body.String(), added) {
		t.Fatal("discarded candidate changed live health")
	}
	if err := h.registry.Reload(writeTenantsConfig(t, dir, "", wafTenantYAML(added, server.URL, "SecRuleEngine On")), h); err != nil {
		t.Fatal(err)
	}
	if gaugeValue(t, upstreamHealthy.WithLabelValues(added, server.URL)) != 1 {
		t.Fatal("published health missing")
	}
}

func TestMetricOwnersAcrossReintroduction(t *testing.T) {
	server := httptest.NewServer(http.NotFoundHandler())
	defer server.Close()
	for _, first := range []int{0, 1} {
		h := NewProxyHandler(NewWAFRegistry())
		dir := t.TempDir()
		const tenant = "returning.example.com"
		load := func(name string) {
			path := writeTenantsConfig(t, dir, "", wafTenantYAML(name, server.URL, "SecRuleEngine On"))
			if err := h.registry.Reload(path, h); err != nil {
				t.Fatal(err)
			}
		}
		var held [2]*TenantState
		for i := range held {
			load(tenant)
			entry, _, _ := h.registry.Get(tenant)
			held[i] = entry.state
			held[i].refs.Add(1)
			load("other.example.com")
		}
		key := upstreamLabels{tenant, server.URL}
		h.releaseTenant(held[first])
		if h.metricOwners[key] != 1 || gaugeValue(t, upstreamHealthy.WithLabelValues(tenant, server.URL)) != 1 {
			t.Fatal("remaining owner lost metrics")
		}
		h.releaseTenant(held[1-first])
		if _, ok := h.metricOwners[key]; ok {
			t.Fatal("stale metric owner")
		}
		if err := h.Close(); err != nil {
			t.Fatal(err)
		}
	}
}
