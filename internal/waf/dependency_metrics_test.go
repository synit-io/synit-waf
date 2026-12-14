package waf

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
)

func gaugeValue(t *testing.T, g prometheus.Gauge) float64 {
	t.Helper()
	var metric dto.Metric
	if err := g.Write(&metric); err != nil {
		t.Fatal(err)
	}
	return metric.GetGauge().GetValue()
}

func TestRejectedReloadPreservesCrowdSecObservation(t *testing.T) {
	var down atomic.Bool
	lapi := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if down.Load() {
			w.WriteHeader(503)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, "null")
	}))
	defer lapi.Close()
	h := NewProxyHandler(NewWAFRegistry())
	defer func() { _ = h.Close() }()
	path := writeReloadConfig(t, t.TempDir(), lapi.URL, "  security_dependency_failure_mode: fail_closed\n  allow_insecure_service_urls: true", "SecRuleEngine On")
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	tenant := cfg.Tenants["api.example.com"]
	tenant.Security.CrowdSecEnabled = new(true)
	cfg.Tenants["api.example.com"] = tenant
	cfg.CrowdSec.APIUrl = lapi.URL + "/"
	cfg.CrowdSec.APIKey = "fixture"
	if err := h.registry.prepare(t.Context(), cfg, h, false); err != nil {
		t.Fatal(err)
	}
	old := h.bouncer.Load()
	down.Store(true)
	if err := h.registry.prepare(t.Context(), cfg, h, false); err == nil {
		t.Fatal("expected rejected probe")
	}
	if !h.ReadinessReport().Ready || gaugeValue(t, dependencyHealthy.WithLabelValues("crowdsec", "global")) != 1 {
		t.Fatal("candidate changed live health")
	}
	if err := h.registry.Reload(path, h); err != nil {
		t.Fatal(err)
	}
	h.recordCrowdSec(old, false)
	assertDependencyRemoved(t, h, "crowdsec")
}

func assertDependencyRemoved(t *testing.T, h *ProxyHandler, component string) {
	t.Helper()
	w := httptest.NewRecorder()
	NewAdminHTTPHandler(h).ServeHTTP(w, httptest.NewRequest("GET", "/metrics", nil))
	if gaugeValue(t, dependencyEnabled.WithLabelValues(component)) != 0 || strings.Contains(w.Body.String(), `dependency_last_success{component="`+component+`"`) || strings.Contains(w.Body.String(), `dependency_last_success_timestamp_seconds{component="`+component+`"`) {
		t.Fatalf("stale %s observation", component)
	}
}

func TestGuardObservationsFollowActiveTenant(t *testing.T) {
	guard := func(code int) *httptest.Server {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(code)
			_, _ = io.WriteString(w, `{"scores":[0]}`)
		}))
		t.Cleanup(s.Close)
		return s
	}
	healthy, down := guard(200), guard(503)
	dir := t.TempDir()
	h := NewProxyHandler(NewWAFRegistry())
	defer func() { _ = h.Close() }()
	tenant := func(name, url string) string {
		return fmt.Sprintf(`  %s:
    upstreams: [{url: %q}]
    security:
      waf_enabled: false
      llm_protection: {enabled: true, mode: ml, sidecar_url: %q, sidecar_token: fixture}
`, name, healthy.URL, url)
	}
	load := func(tenants string) {
		path := writeTenantsConfig(t, dir, "  allow_insecure_service_urls: true", tenants)
		if err := h.registry.Reload(path, h); err != nil {
			t.Fatal(err)
		}
	}
	load(tenant("a.example.com", healthy.URL) + tenant("b.example.com", down.URL))
	for _, name := range []string{"a.example.com", "b.example.com"} {
		entry, _, _ := h.registry.Get(name)
		obs := entry.state.guardObservation
		if gaugeValue(t, obs.status) != -1 {
			t.Fatal("unobserved guard not unknown")
		}
		req := withRequestInfo(httptest.NewRequest("POST", "/", nil), &requestInfo{entry: entry, matched: true, tenant: name})
		policy := entry.Tenant.Security.LLMProtection
		policy.Timeout = time.Second
		_, err := h.querySidecar(req.Context(), name, "/", policy, []string{"test"})
		if (err == nil) != (name == "a.example.com") {
			t.Fatalf("guard response: %v", err)
		}
	}
	a, _, _ := h.registry.Get("a.example.com")
	b, _, _ := h.registry.Get("b.example.com")
	if gaugeValue(t, a.state.guardObservation.status) != 1 || gaugeValue(t, b.state.guardObservation.status) != 0 {
		t.Fatal("guard statuses clobbered each other")
	}
	var wg sync.WaitGroup
	wg.Go(func() {
		for range 1000 {
			a.state.guardObservation.record(true)
		}
	})
	load(tenant("a.example.com", down.URL))
	wg.Wait()
	current, _, _ := h.registry.Get("a.example.com")
	if gaugeValue(t, current.state.guardObservation.status) != -1 {
		t.Fatal("previous guard result retained")
	}
	load(wafTenantYAML("other.example.com", healthy.URL, "SecRuleEngine On"))
	a.state.guardObservation.record(false)
	assertDependencyRemoved(t, h, "llm_guard")
}
