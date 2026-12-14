package waf

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/fsnotify/fsnotify"
)

func TestWatchConfigReloadsTenantShardChanges(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer upstream.Close()
	dir := t.TempDir()
	path := writeReloadConfig(t, dir, upstream.URL, "", "SecRuleEngine On")
	shards := filepath.Join(dir, "tenants.d")
	if err := os.Mkdir(shards, 0o700); err != nil {
		t.Fatalf("create shards: %v", err)
	}

	registry := NewWAFRegistry()
	h := NewProxyHandler(registry)
	if err := registry.Reload(path, h); err != nil {
		t.Fatalf("initial reload: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	ready := make(chan struct{})
	go func() { defer close(done); watchConfig(ctx, registry, path, h, ready, fsnotify.NewWatcher) }()
	defer func() { cancel(); <-done; _ = h.Close() }()
	<-ready

	shard := fmt.Sprintf(`tenants:
  "shard.example.com":
    upstreams:
      - url: %q
    security:
      waf_enabled: false
`, upstream.URL)
	if err := os.WriteFile(filepath.Join(shards, "tenant.yml"), []byte(shard), 0o600); err != nil {
		t.Fatalf("write shard: %v", err)
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, _, ok := registry.Get("shard.example.com"); ok {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("tenant shard change did not trigger reload")
}

func TestWatchConfigHandlesTenantDirectoryRecreation(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer upstream.Close()
	dir := t.TempDir()
	path := writeReloadConfig(t, dir, upstream.URL, "", "SecRuleEngine On")
	shards := filepath.Join(dir, "tenants.d")
	if err := os.Mkdir(shards, 0o700); err != nil {
		t.Fatalf("create shards: %v", err)
	}

	registry := NewWAFRegistry()
	h := NewProxyHandler(registry)
	if err := registry.Reload(path, h); err != nil {
		t.Fatalf("initial reload: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	ready := make(chan struct{})
	go func() { defer close(done); watchConfig(ctx, registry, path, h, ready, fsnotify.NewWatcher) }()
	defer func() { cancel(); <-done; _ = h.Close() }()
	<-ready

	if err := os.Remove(shards); err != nil {
		t.Fatalf("remove empty shard directory: %v", err)
	}
	if err := os.Mkdir(shards, 0o700); err != nil {
		t.Fatalf("recreate shards: %v", err)
	}
	shard := fmt.Sprintf(`tenants:
  "recreated.example.com":
    upstreams:
      - url: %q
    security:
      waf_enabled: false
`, upstream.URL)
	if err := os.WriteFile(filepath.Join(shards, "tenant.yml"), []byte(shard), 0o600); err != nil {
		t.Fatalf("write recreated shard: %v", err)
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, _, ok := registry.Get("recreated.example.com"); ok {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("recreated tenant shard directory was not watched")
}

func TestWatcherReconcilesAfterRegistrationFailure(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "missing")
	h := NewProxyHandler(NewWAFRegistry())
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	ready := make(chan struct{})
	go func() {
		defer close(done)
		watchConfig(ctx, h.registry, filepath.Join(dir, "config.yml"), h, ready, fsnotify.NewWatcher)
	}()
	defer func() { cancel(); <-done; _ = h.Close() }()
	<-ready
	upstream := httptest.NewServer(http.NotFoundHandler())
	defer upstream.Close()
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	writeReloadConfig(t, dir, upstream.URL, "", "SecRuleEngine On")
	for deadline := time.Now().Add(4 * time.Second); time.Now().Before(deadline); {
		if h.registry.HasTenant("api.example.com") {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("configuration missed during outage")
}

func TestWatcherRegistrationGapOverflowAndDirectoryReplacement(t *testing.T) {
	server := httptest.NewServer(http.NotFoundHandler())
	defer server.Close()
	dir := filepath.Join(t.TempDir(), "config")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	write := func(host string) string {
		return writeTenantsConfig(t, dir, "", wafTenantYAML(host, server.URL, "SecRuleEngine On"))
	}
	path := write("old.example.com")
	h := NewProxyHandler(NewWAFRegistry())
	defer func() { _ = h.Close() }()
	if err := h.registry.Reload(path, h); err != nil {
		t.Fatal(err)
	}
	write("gap.example.com")
	ctx, cancel := context.WithCancel(t.Context())
	ready, done := make(chan struct{}), make(chan struct{})
	created := make(chan *fsnotify.Watcher, 4)
	inject := true
	factory := func() (*fsnotify.Watcher, error) {
		w, err := fsnotify.NewWatcher()
		if err == nil {
			// The backend owns and closes its real error channel. Inject the
			// overflow through an independent channel before handing off the watcher.
			if inject {
				w.Errors = make(chan error)
				inject = false
			}
			select {
			case created <- w:
			case <-ctx.Done():
			}
		}
		return w, err
	}
	go func() { defer close(done); watchConfig(ctx, h.registry, path, h, ready, factory) }()
	defer func() { cancel(); <-done }()
	<-ready
	if !h.registry.HasTenant("gap.example.com") {
		t.Fatal("missed edit before registration")
	}
	first := <-created
	select {
	case first.Errors <- fsnotify.ErrEventOverflow:
	case <-time.After(3 * time.Second):
		t.Fatal("watcher not active")
	}
	write("overflow.example.com")
	select {
	case <-created:
	case <-time.After(3 * time.Second):
		t.Fatal("watcher not rebuilt")
	}
	wait := func(host string) {
		t.Helper()
		for end := time.Now().Add(5 * time.Second); time.Now().Before(end); {
			if h.registry.HasTenant(host) {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("did not reconcile %s", host)
	}
	wait("overflow.example.com")
	if err := os.Rename(dir, dir+".old"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	write("replacement.example.com")
	wait("replacement.example.com")
}

func TestWatcherShutdownDuringProbe(t *testing.T) {
	started := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-r.Context().Done()
	}))
	defer server.Close()
	h := NewProxyHandler(NewWAFRegistry())
	defer func() { _ = h.Close() }()
	path := writeTenantsConfig(t, t.TempDir(), "", fmt.Sprintf("  probe.example.com:\n    health_check: {path: /ready, timeout: 1m}\n    upstreams: [{url: %q}]\n    security: {waf_enabled: false}\n", server.URL))
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan struct{})
	go func() { defer close(done); WatchConfig(ctx, h.registry, path, h) }()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("no health probe")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("shutdown blocked on probe")
	}
	if h.registry.HasTenant("probe.example.com") {
		t.Fatal("published canceled configuration")
	}
}

func TestWatcherDistinguishesFailedReconciliation(t *testing.T) {
	server := httptest.NewServer(http.NotFoundHandler())
	defer server.Close()
	dir := t.TempDir()
	path := writeReloadConfig(t, dir, server.URL, "", "SecRuleEngine On")
	h := NewProxyHandler(NewWAFRegistry())
	defer func() { _ = h.Close() }()
	if err := h.registry.Reload(path, h); err != nil {
		t.Fatal(err)
	}
	writeReloadConfig(t, dir, server.URL, "", "InvalidDirective example")
	ctx, cancel := context.WithCancel(t.Context())
	ready, done := make(chan struct{}), make(chan struct{})
	go func() { defer close(done); watchConfig(ctx, h.registry, path, h, ready, fsnotify.NewWatcher) }()
	defer func() { cancel(); <-done }()
	<-ready
	if gaugeValue(t, watcherHealthy) != 1 || gaugeValue(t, configSynced) != 0 || !h.registry.HasTenant("api.example.com") {
		t.Fatal("failed reload confused with watch outage")
	}
	writeReloadConfig(t, dir, server.URL, "", "SecRuleEngine On")
	for end := time.Now().Add(4 * time.Second); time.Now().Before(end); {
		if gaugeValue(t, configSynced) == 1 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("configuration did not recover")
}

func TestGlobalCapacitySurvivesReconciliation(t *testing.T) {
	server := httptest.NewServer(http.NotFoundHandler())
	defer server.Close()
	h := NewProxyHandler(NewWAFRegistry())
	defer func() { _ = h.Close() }()
	dir := t.TempDir()
	const initial = "  global_rate_limit: {requests_per_minute: 1, burst: 1}"
	load := func(policy, rules string) string {
		path := writeReloadConfig(t, dir, server.URL, policy, rules)
		if err := h.registry.Reload(path, h); err != nil {
			t.Fatal(err)
		}
		return path
	}
	path := load(initial, "SecRuleEngine On")
	if !h.globalLimiter.Load().Allow() {
		t.Fatal("missing initial capacity")
	}
	ctx, cancel := context.WithCancel(t.Context())
	ready, done := make(chan struct{}), make(chan struct{})
	go func() { defer close(done); watchConfig(ctx, h.registry, path, h, ready, fsnotify.NewWatcher) }()
	<-ready
	cancel()
	<-done
	if h.globalLimiter.Load().Allow() {
		t.Fatal("watcher replenished capacity")
	}
	load(initial, "SecRuleEngine On")
	load(initial, "SecRuleEngine DetectionOnly")
	if h.globalLimiter.Load().Allow() {
		t.Fatal("unrelated reload replenished capacity")
	}
	load("  global_rate_limit: {requests_per_minute: 2, burst: 1}", "SecRuleEngine On")
	if !h.globalLimiter.Load().Allow() {
		t.Fatal("rate change did not replace bucket")
	}
	load("  global_rate_limit: {requests_per_minute: 2, burst: 2}", "SecRuleEngine On")
	if !h.globalLimiter.Load().AllowN(time.Now(), 2) {
		t.Fatal("burst change not applied")
	}
	load("", "SecRuleEngine On")
	if h.globalLimiter.Load() != nil {
		t.Fatal("limiter still enabled")
	}
	load(initial, "SecRuleEngine On")
	if !h.globalLimiter.Load().Allow() {
		t.Fatal("missing capacity after re-enabling")
	}
}
