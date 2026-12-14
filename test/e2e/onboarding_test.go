package tests

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSourceOnboarding(t *testing.T) {
	example, err := os.ReadFile(filepath.Join(projectRootFromRuntime(t), "assets", "examples", "local-config.yml"))
	if err != nil {
		t.Fatal(err)
	}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("upstream-ok")) }))
	defer upstream.Close()
	path := writeConfig(t, filepath.Join(t.TempDir(), "config.yml"), strings.Replace(string(example), "http://127.0.0.1:5678", upstream.URL, 1))
	if out, err := exec.Command(wafBinary.get(t), "-validate-runtime", "-config", path).CombinedOutput(); err != nil {
		t.Fatalf("runtime preflight: %v: %s", err, out)
	}
	w := startWAF(t, path)
	assertProxyResponse(t, w.URL, "demo.example.com", "/", 200, "upstream-ok")
}

func TestRuntimeValidationMatchesListenerStartup(t *testing.T) {
	for _, tc := range []struct{ public, admin, want string }{
		{"127.0.0.1:9090", "127.0.0.1:9090", "must use different addresses"},
		{"[::1]:9090", "[0:0:0:0:0:0:0:1]:9090", "must use different addresses"},
		{"[:::]:8080", ":9090", "invalid bracketed IPv6"},
		{":8080", "[2001:db8:::1]:9090", "invalid bracketed IPv6"},
	} {
		for _, flags := range [][]string{{"-validate-runtime"}, nil} {
			binary := wafBinary.get(t)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			cmd := exec.CommandContext(ctx, binary, append([]string{"-config", filepath.Join(projectRootFromRuntime(t), "assets", "examples", "local-config.yml")}, flags...)...)
			cmd.Env = append(os.Environ(), "EDGE_WAF_ADDR="+tc.public, "WAF_GLOBAL_ADMIN_ADDRESS="+tc.admin)
			out, err := cmd.CombinedOutput()
			cancel()
			if err == nil || !strings.Contains(string(out), tc.want) {
				t.Fatalf("expected listener conflict with flags %v: %v", flags, err)
			}
		}
	}
}
