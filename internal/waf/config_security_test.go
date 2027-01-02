package waf

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/types"
)

func TestTenantDirectivesRejectUninspectableArguments(t *testing.T) {
	formAtLimit := strings.Repeat("x=1&", 999) + "x=1"
	jsonAtLimit := `{"values":[` + strings.Repeat("0,", 999) + `0]}`
	business := sampleRules(t, "examples/optimized-config.yml")["business-core"]
	multipartField := "--boundary\r\nContent-Disposition: form-data; name=\"field\"\r\n\r\nvalue\r\n"
	const multipartType = "multipart/form-data; boundary=boundary"
	for _, tc := range []struct {
		name        string
		query       string
		body        string
		contentType string
		rules       string
		audit       bool
		blocked     bool
		wantID      int
	}{
		{name: "empty JSON object", body: `{"secret":{}}`, contentType: "application/json", rules: business, blocked: true, wantID: 240002},
		{name: "empty JSON array", body: `{"api_key":[]}`, contentType: "application/json", rules: business, blocked: true, wantID: 240002},
		{name: "ordinary JSON keys", body: `{"items":[],"options":{}}`, contentType: "application/json", rules: business},
		{name: "multipart at limit", rules: "SecArgumentsLimit 1\n", contentType: multipartType, body: multipartField + "--boundary--\r\n"},
		{name: "multipart over limit", rules: "SecArgumentsLimit 1\n", contentType: multipartType, body: multipartField + multipartField + "--boundary--\r\n", blocked: true, wantID: 440001},
		{name: "audit multipart over limit", rules: "SecArgumentsLimit 1\n", contentType: multipartType, body: multipartField + multipartField + "--boundary--\r\n", audit: true, wantID: 440001},
		{name: "query at limit", query: formAtLimit},
		{name: "query over limit", query: formAtLimit + "&tail=1", blocked: true, wantID: 440002},
		{name: "form at limit", body: formAtLimit, contentType: "application/x-www-form-urlencoded"},
		{name: "form over limit", body: formAtLimit + "&tail=1", contentType: "application/x-www-form-urlencoded", blocked: true, wantID: 440001},
		{name: "json at limit", body: jsonAtLimit, contentType: "application/json"},
		{name: "json over limit", body: strings.TrimSuffix(jsonAtLimit, "]}") + ",0]}", contentType: "application/json", blocked: true, wantID: 440001},
		{name: "raised operator limit", query: formAtLimit + "&tail=1", rules: "SecArgumentsLimit 2000\n"},
		{name: "audit query over limit", query: formAtLimit + "&tail=1", audit: true, wantID: 440002},
		{name: "audit body over limit", body: formAtLimit + "&tail=1", contentType: "application/x-www-form-urlencoded", audit: true, wantID: 440001},
		{
			name: "multipart duplicate header", contentType: "multipart/form-data; boundary=boundary",
			body: "--boundary\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.txt\"\r\n" +
				"Content-Disposition: form-data; name=\"hidden\"\r\n\r\ncontent\r\n--boundary--\r\n",
			blocked: true, wantID: 440005,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tenant := Tenant{}
			tenant.Security.AuditMode = tc.audit
			tenant.Security.CustomRules = tc.rules + `
SecRequestBodyAccess On
SecRule REQUEST_HEADERS:Content-Type "@streq application/json" "id:1001,phase:1,pass,nolog,ctl:requestBodyProcessor=JSON"
`
			var matchedID int
			waf, err := coraza.NewWAF(coraza.NewWAFConfig().
				WithDirectives(tenantDirectives(AppConfig{}, tenant)).
				WithErrorCallback(func(m types.MatchedRule) {
					if matchedID == 0 {
						matchedID = m.Rule().ID()
					}
				}))
			if err != nil {
				t.Fatalf("create tenant WAF: %v", err)
			}
			h := NewProxyHandler(NewWAFRegistry())
			t.Cleanup(func() { _ = h.Close() })
			method := http.MethodGet
			if tc.body != "" {
				method = http.MethodPost
			}
			req := httptest.NewRequest(method, "http://example.com/?"+tc.query, strings.NewReader(tc.body))
			req.Header.Set("Content-Type", tc.contentType)
			response := httptest.NewRecorder()
			if blocked := h.applyWAF(response, req, waf); blocked != tc.blocked {
				t.Fatalf("blocked = %v, want %v", blocked, tc.blocked)
			}
			if tc.blocked && response.Code != http.StatusForbidden {
				t.Errorf("status = %d, want 403", response.Code)
			}
			if matchedID != tc.wantID {
				t.Errorf("matched rule %d, want %d", matchedID, tc.wantID)
			}
		})
	}
}

func TestTenantDirectivesRejectMalformedURI(t *testing.T) {
	for _, uri := range []string{"/valid", "/bad%zz"} {
		t.Run(uri, func(t *testing.T) {
			waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(tenantDirectives(AppConfig{}, Tenant{})))
			if err != nil {
				t.Fatalf("create tenant WAF: %v", err)
			}
			tx := waf.NewTransaction()
			t.Cleanup(func() { _ = tx.Close() })
			tx.ProcessURI(uri, http.MethodGet, "HTTP/1.1")
			interruption := tx.ProcessRequestHeaders()
			if uri == "/valid" {
				if interruption != nil {
					t.Fatalf("valid URI rejected: %+v", interruption)
				}
			} else if interruption == nil || interruption.Status != http.StatusForbidden {
				t.Fatalf("malformed URI interruption = %+v, want 403", interruption)
			}
		})
	}
}
