package waf

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/types"
)

// CRS is operator-supplied. Use the stock setup and the matching Coraza
// configuration so rule ID collisions and changes in CRS defaults are visible.
func TestCRSProfiles(t *testing.T) {
	dir := os.Getenv("SYNIT_TEST_CRS_DIR")
	if dir == "" {
		t.Skip("set SYNIT_TEST_CRS_DIR or run make test-crs")
	}
	for _, tc := range []struct {
		name, profile, setup string
	}{
		{"wordpress", "wordpress", ""},
		{"api", "api-strict", ""},
		{"restricted", "api-strict", `SecAction "id:900200,phase:1,pass,nolog,setvar:'tx.allowed_methods=GET HEAD POST OPTIONS'"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			profile, err := os.ReadFile("../../assets/rules/profiles/" + tc.profile + ".conf")
			if err != nil {
				t.Fatal(err)
			}
			for _, level := range []int{1, 2, 3, 4} {
				t.Run("PL"+strconv.Itoa(level), func(t *testing.T) {
					// Each level owns its engine. Requests within a level share the rule callback.
					t.Parallel()
					var tenant Tenant
					tenant.Security.ParanoiaLevel = level
					tenant.Security.CustomRules = `Include coraza.conf-recommended
SecAuditEngine Off
Include crs-setup.conf
` + tc.setup + "\n" + string(profile) + "\nInclude rules/*.conf\n"
					var ids []int
					engine, err := coraza.NewWAF(coraza.NewWAFConfig().
						WithRootFS(os.DirFS(dir)).
						WithDirectives(tenantDirectives(AppConfig{}, tenant)).
						WithErrorCallback(func(m types.MatchedRule) { ids = append(ids, m.Rule().ID()) }))
					if err != nil {
						t.Fatal(err)
					}
					h := NewProxyHandler(NewWAFRegistry())
					t.Cleanup(func() { _ = h.Close() })
					seen := make(map[crsRequest]bool)
					for _, r := range crsProfileRequests(tc.name, level) {
						input := r
						input.wantRule = 0
						if seen[input] {
							t.Fatalf("duplicate CRS request: %s %s", r.method, r.path)
						}
						seen[input] = true
						t.Run(r.method+" "+r.path, func(t *testing.T) {
							ids = nil
							req := httptest.NewRequest(r.method, r.path, strings.NewReader(r.body))
							req.Header.Set("Accept", "*/*")
							req.Header.Set("User-Agent", "Mozilla/5.0")
							if r.contentType != "" {
								req.Header.Set("Content-Type", r.contentType)
								req.Header.Set("Content-Length", strconv.Itoa(len(r.body)))
							}
							w := httptest.NewRecorder()
							blocked := h.applyWAF(w, req, engine)
							if r.wantRule == 0 {
								if blocked || len(ids) != 0 {
									t.Errorf("unexpected block=%v, rules=%v", blocked, ids)
								}
							} else if !blocked || w.Code != http.StatusForbidden || !slices.Contains(ids, r.wantRule) {
								t.Errorf("blocked=%v, status=%d, rules=%v, want 403 with rule %d", blocked, w.Code, ids, r.wantRule)
							}
						})
					}
				})
			}
		})
	}
}

type crsRequest struct {
	method, path, contentType, body string
	wantRule                        int // zero means no block or logged CRS match
}

func crsProfileRequests(profile string, level int) []crsRequest {
	const jsonType = "application/json"
	if profile == "restricted" {
		return []crsRequest{
			{"POST", "/v1/users/7", jsonType, `{"name":"Zoë"}`, 0},
			{"PUT", "/v1/users/7", jsonType, `{"name":"Zoë"}`, 911100},
		}
	}
	if profile == "api" {
		cases := []crsRequest{
			{"PUT", "/v1/users/7", jsonType, `{"name":"Zoë"}`, 0},
			{"GET", "/v1/orders?status=paid&page=2", "", "", 0},
			{"POST", "/v1/orders", jsonType, `{"address":{"city":"München"},"items":[{"sku":"A-42","quantity":2}]}`, 0},
			{"PATCH", "/v1/orders/42", "application/merge-patch+json", `{"note":"Leave at reception"}`, 0},
			{"POST", "/v1/orders", "application/json; charset=utf-8", `{"items":[{"sku":"A42","quantity":2}]}`, 0},
			{"DELETE", "/v1/orders/42", "", "", 0},
			{"HEAD", "/v1/orders/42", "", "", 0},
			{"OPTIONS", "/v1/orders", "", "", 0},
			{"GET", "/v1/orders?file=wp-config.php", "", "", 930120},
			{"GET", "/v1/export.sql", "", "", 210003},
			{"POST", "/v1/orders", "text/plain", "example", 210002},
			{"TRACE", "/v1/orders", "", "", 210001},
		}
		if level >= 3 {
			cases = append(cases,
				crsRequest{"PUT", "/v1/users/7", jsonType, `{"name":"Zoë","other":"München"}`, 920272},
				crsRequest{"POST", "/v1/orders", jsonType, `{"note":"München!"}`, 920272})
		}
		if level == 4 {
			cases = append(cases, crsRequest{"POST", "/v1/orders", jsonType, `{"note":"Leave at reception","other":"two words"}`, 920273})
		}

		return cases
	}
	const form = "application/x-www-form-urlencoded"
	cases := []crsRequest{
		{"GET", "/wp-admin/edit.php?s=wp-config.php&post_type=post", "", "", 0},
		{"POST", "/wp-json/wp/v2/posts/42", jsonType, `{"title":"Editing wp-config.php","content":"<p>Disable /xmlrpc.php</p>","status":"draft"}`, 0},
		{"POST", "/wp-json/wp/v2/posts", jsonType, `{"title":"Neues aus Köln","content":"<p>Tea &amp; coffee</p>","status":"draft"}`, 0},
		{"POST", "/wp-json/wp/v2/posts/42", jsonType, `{"content":"<p class='intro'>Welcome</p>"}`, 0},
		{"POST", "/wp-json/wp/v2/posts/42", jsonType, `{"content":"<p class=\"wp-block-paragraph\">Hello</p>"}`, 0},
		{"POST", "/wp-admin/admin-ajax.php", form, "action=heartbeat&screen_id=post&has_focus=true", 0},
		{"POST", "/wp-admin/post.php", form, "action=editpost&content=%3Cp%3EWelcome%3C%2Fp%3E", 0},
		{"POST", "/wp-admin/post.php", form, "action=editpost&content=%3Cp+class%3D%22intro%22%3EHello%3C%2Fp%3E", 0},
		{"GET", "/wp-config.php.bak", "", "", 211002},
		{"POST", "/xmlrpc.php", "text/xml", "<methodCall/>", 211003},
		{"GET", "/wp-admin/edit.php?s=wp-config.php&other=wp-config.php", "", "", 930120},
		{"GET", "/wp-admin/edit.php?s=wp-config.php&s=wp-config.php", "", "", 930120},
		{"GET", "/wp-admin/edit.php?s=wp-config.php.bak", "", "", 930120},
		{"GET", "/wp-admin/options.php?s=wp-config.php", "", "", 930120},
		{"POST", "/wp-json/wp/v2/posts/42", jsonType, `{"title":"Editing wp-config.php","other":"wp-config.php"}`, 930120},
		// Profile exceptions must not apply to other routes, fields or unrecognized syntax.
		{"POST", "/wp-json/wp/v2/pages", jsonType, `{"content":"<p style='color:blue'>Hello</p>"}`, 941100},
		{"POST", "/wp-json/wp/v2/posts/42", jsonType, `{"content":"<p style='color:blue'>Hello</p>","other":"<p style='color:blue'>Hello</p>"}`, 941100},
		{"POST", "/wp-json/wp/v2/posts/42", jsonType, `{"content":"<!-- wp:studio/card {\"settings\":{\"tone\":\"info\"}} /-->"}`, 941180},
		{"POST", "/wp-json/wp/v2/posts/42", jsonType, `{"content":"<p style='color:blue' data-custom='other'>Hello</p>"}`, 941100},
	}
	for _, html := range []string{
		`<!-- wp:studio/callout {"tone":"info","showIcon":true} --><div class="wp-block-studio-callout" role="note" aria-label="Hinweis"><p>Mehr erfahren</p></div><!-- /wp:studio/callout -->`,
		`<!-- wp:shop/product-grid {"columns":3,"category":"books"} /-->`,
		`<!-- wp:studio/card --><section id="news" class="wp-block-studio-card" data-id="42"><h2>News</h2><p>Summer</p></section><!-- /wp:studio/card -->`,
		`<p style='color:blue'>Welcome</p>`,
		`<p class="intro" style="color: #246; background-color: #f5f5f5; font-size: 1.25rem; text-align: center;">Willkommen</p>`,
		`<div style="padding:16px;border-radius:8px"><p><span style="font-weight:700">Hello</span></p></div>`,
		`<p><a class="button" href="https://example.org/news" target="_blank" rel="noopener noreferrer" aria-label="More news">Read more</a></p>`,
		`<figure class="wp-block-image"><img src="https://example.org/media/lake.jpg" alt="See in Köln" width="640" height="480" loading="lazy" /></figure>`,
		`<!-- wp:studio/banner {"align":"wide","title":"Neue Beiträge"} --><div class="wp-block-studio-banner" style="background-color:#123456"><p>News</p></div><!-- /wp:studio/banner -->`,
		`<!-- wp:paragraph {"style":{"color":{"text":"#224466"}}} --><p class="has-text-color" style="color:#224466">Willkommen</p><!-- /wp:paragraph -->`,
		`<p><em>Welcome</em></p>`,
		`<h2>News</h2><p>Visit <strong>Berlin</strong> in <em>July</em>.</p>`,
		`<p>Read <a href="https://example.org/news">the news</a>.</p>`,
		`<ul><li>Tea</li><li><strong>Coffee</strong></li></ul>`,
		`<!-- wp:paragraph --><p>Hello <strong>world</strong>.</p><!-- /wp:paragraph -->`,
		`<blockquote><p>Grüße aus Köln!</p></blockquote>`,
		"<!-- wp:paragraph -->\n<p>Tea &amp; <strong>coffee</strong></p>\n<!-- /wp:paragraph -->",
		`<!-- wp:list --><ul><!-- wp:list-item --><li>Coffee</li><!-- /wp:list-item --></ul><!-- /wp:list -->`,
	} {
		cases = append(cases,
			crsRequest{"POST", "/wp-json/wp/v2/posts/42", jsonType, `{"content":` + strconv.Quote(html) + "}", 0},
			crsRequest{"POST", "/wp-admin/post.php", form, "action=editpost&content=" + url.QueryEscape(html), 0})
	}
	if level == 4 {
		cases = append(cases, crsRequest{"POST", "/wp-admin/post.php", form, "action=editpost&content=%3Cp%3EHello%3C%2Fp%3E&other=two%20words", 920273})
	}
	if level >= 2 {
		cases = append(cases,
			crsRequest{"POST", "/wp-json/wp/v2/pages", jsonType, `{"content":"<p>Welcome</p>"}`, 941320},
			crsRequest{"POST", "/wp-admin/post.php", form, "action=editpost&content=%3Cp%3EWelcome%3C%2Fp%3E&content=second", 941320},
			crsRequest{"POST", "/wp-json/wp/v2/posts/42", jsonType, `{"content":"<p>Hello</p>","other":"<p>Welcome</p>"}`, 941320},
			crsRequest{"POST", "/wp-json/wp/v2/posts/42", jsonType, `{"content":"<p style='display:grid'>Welcome</p>"}`, 941320},
			crsRequest{"POST", "/wp-admin/post.php", form, "action=editpost&content=%3Cp%3EWelcome%3C%2Fp%3E&other=%3Cp%3EHello%3C%2Fp%3E", 941320})
	}

	return cases
}
