package waf

import (
	"bytes"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/types"
	"gopkg.in/yaml.v3"
)

func newRuleChecker(t *testing.T, rules string) func(*testing.T, *http.Request, bool, int) {
	t.Helper()
	var matchedID int
	var tenant Tenant
	tenant.Security.CustomRules = rules
	engine, err := coraza.NewWAF(coraza.NewWAFConfig().
		WithErrorCallback(func(m types.MatchedRule) { matchedID = m.Rule().ID() }).
		WithRootFS(os.DirFS("../../assets/rules")).
		WithDirectives(tenantDirectives(AppConfig{}, tenant)))
	if err != nil {
		t.Fatal(err)
	}
	h := NewProxyHandler(NewWAFRegistry())
	t.Cleanup(func() { _ = h.Close() })
	return func(t *testing.T, req *http.Request, block bool, wantID int) {
		t.Helper()
		matchedID = 0
		w := httptest.NewRecorder()
		if got := h.applyWAF(w, req, engine); got != block || (got && w.Code != http.StatusForbidden) {
			t.Errorf("blocked=%v, status=%d, want blocked=%v", got, w.Code, block)
		}
		if matchedID != wantID {
			t.Errorf("matched rule %d, want %d", matchedID, wantID)
		}
	}
}

func checkRuleRequests(t *testing.T, rules string, cases []ruleRequest) {
	t.Helper()
	check := newRuleChecker(t, rules)
	for _, tc := range cases {
		t.Run(tc.method+" "+tc.target+" "+tc.mediaType, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, tc.target, nil)
			if tc.mediaType != "" {
				for value := range strings.SplitSeq(tc.mediaType, "\n") {
					req.Header.Add("Content-Type", value)
				}
			}
			check(t, req, tc.block, tc.wantID)
		})
	}
}

type ruleRequest struct {
	method, target, mediaType string
	block                     bool
	wantID                    int
}

func TestBundledProfiles(t *testing.T) {
	// Keep the SQL rule active even when the OS-file exception applies.
	checkRuleRequests(t, `Include profiles/wordpress.conf
SecRule ARGS:marker "@streq test" "id:942100,phase:2,deny,status:403"`, []ruleRequest{
		{"GET", "/wp-admin/edit.php?s=wp-config.php&marker=test", "", true, 942100},
		{"GET", "/wp-admin/../public?marker=test", "", true, 942100},
		{"GET", "/blog/wp-admin/edit.php?marker=test", "", true, 942100},
		{"GET", "/?next=/wp-admin/&marker=test", "", true, 942100},
		{"GET", "/wp%2dconfig.php?v=1", "", true, 211002},
		{"GET", "/blog/wp-config.php.bak", "", true, 211002},
		{"GET", "/docs/my-wp-config.php", "", false, 0},
		{"GET", "/docs/xmlrpc.php-guide", "", false, 0},
		{"GET", "/blog/xmlrpc.php/info", "", true, 211003},
		{"GET", "/xmlrpc.php", "", true, 211003},
		{"GET", "/?page=xmlrpc.php", "", false, 0},
	})
	checkRuleRequests(t, "Include profiles/api-strict.conf", []ruleRequest{
		{"GET", "/backup%2esql?v=1", "", true, 210003},
		{"GET", "/.git/config", "", true, 210003},
		{"GET", "/backup.SQL", "", true, 210003},
		{"GET", "/docs?name=backup.sql", "", false, 0},
		{"GET", "/docs/.environment", "", false, 0},
		{"GET", "/docs/backup.sql.html", "", false, 0},
		{"GET", "/.env.local", "", true, 210003},
		{"OPTIONS", "/", "", false, 0},
		{"PATCH", "/", "", false, 0},
		{"TRACE", "/", "", true, 210001},
		{"POST", "/", "", true, 210004},
		{"PUT", "/", "text/plain", true, 210002},
		{"POST", "/", "application/jsonp", true, 210002},
		{"PUT", "/", "application/json\napplication/json", true, 210004},
		{"POST", "/", "Application/JSON; charset=utf-8", false, 0},
		{"PUT", "/", "application/json", false, 0},
	})
}

// Exercise CRS integration even when the optional rule files are absent.
func TestCRSProfileDefaults(t *testing.T) {
	checkRuleRequests(t, `Include profiles/wordpress.conf
SecRule ARGS "@contains wp-config.php" "id:930120,phase:2,deny,status:403,log"`, []ruleRequest{
		{"GET", "/wp-admin/edit.php?s=wp-config.php", "", false, 0},
		{"GET", "/wp-admin/edit.php?s=wp-config.php&file=wp-config.php", "", true, 930120},
		{"GET", "/wp-admin/edit.php?s=wp-config.php&s=wp-config.php", "", true, 930120},
		{"GET", "/wp-admin/edit.php?s=wp-config.php.bak", "", true, 930120},
	})
	const methods = `Include profiles/api-strict.conf
SecRule REQUEST_METHOD "!@within %{tx.allowed_methods}" "id:911100,phase:1,deny,status:403,log"`
	checkRuleRequests(t, methods, []ruleRequest{{"PUT", "/v1/cart", "application/json", false, 0}})
	checkRuleRequests(t, `SecAction "id:900200,phase:1,nolog,pass,setvar:'tx.allowed_methods=GET HEAD'"
`+methods, []ruleRequest{{"PUT", "/v1/cart", "application/json", true, 911100}})
}

func TestProfileTraffic(t *testing.T) {
	type request struct {
		method, target, mediaType, body string
		wantID                          int
	}
	for _, profile := range []struct {
		name  string
		cases []request
	}{
		{"wordpress", []request{
			{"POST", "/wp-admin/admin-ajax.php", "application/x-www-form-urlencoded", "action=heartbeat&screen_id=post&has_focus=true", 0},
			{"POST", "/wp-json/wp/v2/posts/42", "application/json", `{"title":"Editing wp-config.php","content":"Disable /xmlrpc.php","status":"draft"}`, 0},
			{"GET", "/wp-admin/edit.php?s=wp-config.php&post_type=post", "", "", 0},
			{"GET", "/wp-json/wp/v2/search?search=%2Fxmlrpc.php", "", "", 0},
			{"GET", "/wp-content/uploads/2026/12/wp-config-guide-768x512.png", "", "", 0},
			{"GET", "/wp-content/uploads/2026/12/wp-config.php.png", "", "", 211002},
			{"GET", "/wp-content/uploads/2026/12/wp-config.php.bak", "", "", 211002},
			{"GET", "/wp-config.php.old", "", "", 211002},
			{"POST", "/xmlrpc.php", "text/xml", "<methodCall><methodName>system.listMethods</methodName></methodCall>", 211003},
			{"GET", "/wp-config.php.png", "", "", 211002},
			{"GET", "/wp-content/uploads/2026/12/wp-config.php.png.bak", "", "", 211002},
			{"GET", "/wp-content/uploads/2026/12/wp-config.php", "", "", 211002},
		}},
		{"api-strict", []request{
			{"HEAD", "/v1/orders/42", "", "", 0},
			{"HEAD", "/v1/export.sql?download=1", "", "", 210003},
			{"GET", "/v1/files?name=.env.local", "", "", 0},
			{"POST", "/v1/orders", "application/json; charset=utf-8", `{"items":[{"sku":"A42","quantity":2}]}`, 0},
			{"PUT", "/v1/users/7", "Application/JSON", `{"name":"Zoë"}`, 0},
			{"PATCH", "/v1/orders/42", "application/merge-patch+json", `{"note":"Leave at reception"}`, 0},
			{"POST", "/v1/orders", "application/x-www-form-urlencoded", "sku=A42&quantity=2", 210002},
			{"PUT", "/v1/users/7", "", `{"name":"Zoë"}`, 210004},
			{"HEAD", "/v1/.env.local", "", "", 210003},
			{"HEAD", "/v1/.git/config", "", "", 210003},
		}},
	} {
		t.Run(profile.name, func(t *testing.T) {
			// Exercise profiles alongside a tenant that inspects form and JSON bodies.
			check := newRuleChecker(t, `SecRequestBodyAccess On
SecRule REQUEST_HEADERS:Content-Type "@rx (?i:^application/json(?:;|$))" "id:1001,phase:1,pass,nolog,ctl:requestBodyProcessor=JSON"
Include profiles/`+profile.name+".conf")
			for _, tc := range profile.cases {
				t.Run(tc.method+" "+tc.target, func(t *testing.T) {
					req := httptest.NewRequest(tc.method, tc.target, strings.NewReader(tc.body))
					if tc.mediaType != "" {
						req.Header.Set("Content-Type", tc.mediaType)
					}
					check(t, req, tc.wantID != 0, tc.wantID)
				})
			}
		})
	}
}

func TestWordPressMediaUpload(t *testing.T) {
	check := newRuleChecker(t, "SecRequestBodyAccess On\nInclude profiles/wordpress.conf")
	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	if err := form.WriteField("action", "upload-attachment"); err != nil {
		t.Fatal(err)
	}
	file, err := form.CreateFormFile("async-upload", "setup-notes.txt")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(file, "See wp-config.php and /xmlrpc.php in the setup guide."); err != nil {
		t.Fatal(err)
	}
	if err := form.Close(); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("POST", "/wp-admin/async-upload.php", &body)
	req.Header.Set("Content-Type", form.FormDataContentType())
	check(t, req, false, 0)
}

func TestAPIStrictPreflight(t *testing.T) {
	check := newRuleChecker(t, "Include profiles/api-strict.conf")
	req := httptest.NewRequest("OPTIONS", "/v1/orders", nil)
	req.Header.Set("Origin", "https://shop.example.org")
	req.Header.Set("Access-Control-Request-Method", "POST")
	req.Header.Set("Access-Control-Request-Headers", "content-type")
	check(t, req, false, 0)
}

func sampleRules(t *testing.T, file string) map[string]string {
	t.Helper()
	data, err := os.ReadFile("../../assets/" + file)
	if err != nil {
		t.Fatal(err)
	}
	var cfg AppConfig
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		t.Fatal(err)
	}
	return cfg.WAFRuleSets
}

func TestSampleRuleSets(t *testing.T) {
	for _, sample := range []struct {
		file, name string
		sqlID      int
	}{
		{"config.sample.yml", "base-protection", 110002},
		{"examples/basic-config.yml", "base-protection", 110002},
		{"examples/intermediate-config.yml", "base-protection", 110002},
		{"examples/intermediate-config.yml", "advanced-protection", 120002},
		{"examples/advanced-config.yml", "optimized-protection", 130002},
		{"examples/optimized-config.yml", "optimized-protection", 130002},
	} {
		file, name := sample.file, sample.name
		t.Run(file+"/"+name, func(t *testing.T) {
			rules := sampleRules(t, file)
			sqlID := sample.sqlID
			cases := []ruleRequest{
				{"GET", "/?q=union+select", "", true, sqlID},
				{"GET", "/union%20select", "", true, sqlID},
				{"GET", "/?drop+table=value", "", true, sqlID},
				{"GET", "/?q=drop+table", "", true, sqlID},
				{"GET", "/?q=or+1=1", "", true, sqlID},
				{"GET", "/?q=or+1=10", "", false, 0},
				{"GET", "/?q=union&action=select", "", false, 0},
				{"GET", "/?q=reunion+selection", "", false, 0},
				{"TRACE", "/", "", true, sqlID - 1},
			}
			if file != "config.sample.yml" {
				cases = append(cases, ruleRequest{"GET", "/a/%2e%2e/b", "", true, sqlID + 1})
			}
			if name == "optimized-protection" {
				cases = append(cases,
					ruleRequest{"GET", "/.git/config", "", true, 130005},
					ruleRequest{"GET", "/composer.json.bak", "", true, 130005},
					ruleRequest{"GET", "/.git", "", true, 130005},
					ruleRequest{"GET", "/app/.env.local", "", true, 130005},
					ruleRequest{"GET", "/app/composer%2ejson?v=1", "", true, 130005},
					ruleRequest{"GET", "/?doc=composer.json", "", false, 0},
					ruleRequest{"GET", "/docs/composer.json.html", "", false, 0},
					ruleRequest{"GET", "/docs/.environment", "", false, 0},
					ruleRequest{"GET", "/docs/mybackup.zip", "", false, 0},
					ruleRequest{"GET", "/?q=waitfor+delay", "", true, 130002},
				)
			}
			checkRuleRequests(t, rules[name], cases)
			if file == "examples/optimized-config.yml" {
				checkRuleRequests(t, rules["business-core"], []ruleRequest{
					{"GET", "/%761/orders", "", false, 240001},
					{"GET", "/?next=/v1/orders", "", false, 0},
					{"GET", "/?api_key=example", "", true, 240002},
				})
			}
		})
	}
}

// Stand in for the CRS byte and markup checks when no external CRS is installed.
func TestProfileTextScope(t *testing.T) {
	const jsonBody = `SecRequestBodyAccess On
SecRule REQUEST_HEADERS:Content-Type "@streq application/json" "id:1001,phase:1,pass,nolog,ctl:requestBodyProcessor=JSON"
`
	api := newRuleChecker(t, jsonBody+`Include profiles/api-strict.conf
SecRule ARGS "@validateByteRange 32-126" "id:920272,phase:2,deny,status:403,log"
SecRule ARGS "@rx [ ]" "id:920273,phase:2,deny,status:403,log"`)
	wp := newRuleChecker(t, jsonBody+`Include profiles/wordpress.conf
SecRule ARGS "@contains <" "id:941320,phase:2,deny,status:403,log"
SecRule ARGS "@contains wp-config.php" "id:930120,phase:2,deny,status:403,log"`)
	for _, tc := range []struct {
		path, body string
		want       int
	}{
		{"/v1/orders", `{"name":"Zoë","address":{"city":"München"},"note":"Leave at reception"}`, 0},
		{"/v1/orders", `{"name":"Zoë","other":"München"}`, 920272},
		{"/v1/orders", `{"note":"Leave at reception","other":"two words"}`, 920273},
		{"/wp-json/wp/v2/posts/42", `{"content":"<ul><li><em>Tea</em></li></ul>"}`, 0},
		{"/wp-json/wp/v2/posts/42", `{"content":"<p>wp-config.php</p>"}`, 930120},
		{"/wp-json/wp/v2/posts/42", `{"content":"<p>Tea</p>","other":"<p>Tea</p>"}`, 941320},
		{"/wp-json/wp/v2/posts/42?content=second", `{"content":"<p>Tea</p>"}`, 941320},
		{"/wp-json/wp/v2/posts/42", `{"content":"<p style='color:blue'>Tea</p>"}`, 0},
		{"/wp-json/wp/v2/posts/42", `{"content":"<!-- wp:studio/card {\"title\":\"Tea\"} --><div id=\"card\" aria-label=\"Tea\">Tea</div><!-- /wp:studio/card -->"}`, 0},
		{"/wp-json/wp/v2/posts/42", `{"content":"<p style='display:grid'>Tea</p>"}`, 941320},
		{"/wp-json/wp/v2/posts/42", `{"content":"<p style='color:blue' data-custom='other'>Tea</p>"}`, 941320},
		{"/wp-json/wp/v2/posts/42", `{"content":"<p style='color:blue'>wp-config.php</p>"}`, 930120},
		{"/wp-json/wp/v2/posts/42", `{"content":"<p style='color:blue'>Tea</p><aside>News</aside>"}`, 941320},
	} {
		t.Run(tc.path, func(t *testing.T) {
			check := api
			if strings.HasPrefix(tc.path, "/wp-json/") {
				check = wp
			}
			req := httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(tc.body))
			req.Header.Set("Content-Type", "application/json")
			check(t, req, tc.want != 0, tc.want)
		})
	}
}
