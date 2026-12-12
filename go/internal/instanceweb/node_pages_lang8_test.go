package instanceweb

import (
	"context"
	"html"
	"net/http"
	"net/http/httptest"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// node8Pages: every node page an owner, a member or a visitor sees.
var node8Pages = struct{ public, admin, portal []string }{
	public: []string{"/", "/portal/login", "/admin/login", "/invite/site-check-invalid"},
	admin: []string{"/admin", "/admin/settings", "/admin/settings/login", "/admin/settings/smtp", "/admin/settings/api",
		"/admin/settings/moderation", "/admin/settings/channels", "/admin/settings/oauth", "/admin/server", "/admin/plans",
		"/admin/upstreams", "/admin/users", "/admin/status", "/admin/usage", "/admin/requests", "/admin/admins", "/admin/software",
		"/admin/guide", "/admin/messages", "/admin/payments", "/admin/registrations", "/admin/audit", "/admin/feedback",
		"/admin/upstream-auth", "/admin/ide-ai", "/admin/dist", "/admin/review/plans"},
	portal: []string{"/portal", "/portal/profile", "/portal/billing", "/portal/messages", "/portal/desktop/devices", "/portal/files"},
}

var node8Allowed = map[string]bool{
	"→ Create Token → Edit zone DNS.": true,                              // Cloudflare's own English UI path
	"e.g. 1 Seat":                     true, "e.g. Claude · Codex": true, // placeholders of the English-name fields
	"e.g. Shared access to this node's Claude and Codex accounts": true,
	"day_tokens=plan · Failed to disconnect SSH: x":               true, "+30 days": true, // audit record data of the fixture
}

var (
	node8Strip = regexp.MustCompile(`(?is)<(script|style|code|pre|template)\b.*?</(script|style|code|pre|template)>|<!--.*?-->|<section class="settings-help-content".*?</section>`)
	node8Tag   = regexp.MustCompile(`(?s)<[^>]*>`)
	node8Attr  = regexp.MustCompile(`(?i)\s(placeholder|title|aria-label|alt|value)="([^"]*)"`)
	node8Word  = regexp.MustCompile(`[A-Za-z]{3,}`)
)

// node8Texts: visible text nodes and the human attributes of a page body
// (outside <code>/<pre>/scripts).
func node8Texts(body string) map[string]bool {
	if i := strings.Index(body, "</header>"); i >= 0 {
		body = body[i:]
	}
	if i := strings.LastIndex(body, `<footer class="ow-chrome"`); i >= 0 {
		body = body[:i]
	}
	body = node8Strip.ReplaceAllString(body, " ")
	out := map[string]bool{}
	for _, m := range node8Attr.FindAllStringSubmatch(body, -1) {
		if m[1] != "value" {
			out[strings.TrimSpace(html.UnescapeString(m[2]))] = true
		}
	}
	for _, s := range node8Tag.Split(body, -1) {
		s = strings.Join(strings.Fields(html.UnescapeString(s)), " ")
		if s != "" {
			out[s] = true
		}
	}
	return out
}

// 1.0.35: every node page (visitor, owner admin incl.
// /admin/settings, member portal) speaks all 8 languages. For each page and
// each extra language, no text node or human attribute may be an English
// text that the language has a different word for (a ui8.json row, or any
// English-only text absent from the Chinese page). The help panels carry all
// languages as tabs and are checked by TestUI8TableCoversTemplates.
// Allowed on purpose: Cloudflare's own English menu path, the examples in
// the English-name fields of a plan, and audit record data.
func TestNodePagesHaveNoEnglishLeftovers(t *testing.T) {
	a := portalUsersApp(t)
	nodeSSOConfigure(t, a)
	ctx := context.Background()
	owner, err := a.ensureSSOAdmin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	oid, _ := toInt64(owner["id"])
	if _, err := a.Store.DB.Exec("INSERT INTO users(id,username,email,status,plan_id,expires_at,password_hash,created_at) VALUES(7,'preview','preview@example.invalid','active',NULL,9999999999,'MOCK_HASH_654321',1)"); err != nil {
		t.Fatal(err)
	}
	ac, uc := adminCookie(t, a, oid, pyStr(owner["username"])), userCookie(t, a, 7)
	get := func(path, lang string, c *http.Cookie) (int, string) {
		req := httptest.NewRequest("GET", "https://node.example.invalid"+path, nil)
		req.AddCookie(&http.Cookie{Name: "lang", Value: lang})
		if c != nil {
			req.AddCookie(c)
		}
		rec := httptest.NewRecorder()
		a.ServeHTTP(rec, req)
		return rec.Code, rec.Body.String()
	}
	left := map[string]map[string]bool{}
	known := map[string]bool{}
	for _, en := range ui8EnglishTable(t) {
		known[strings.TrimSpace(en)] = true
	}
	for en := range ui8Table() {
		known[strings.TrimSpace(en)] = true
	}
	for _, g := range []struct {
		paths []string
		c     *http.Cookie
	}{{node8Pages.public, nil}, {node8Pages.admin, ac}, {node8Pages.portal, uc}} {
		for _, p := range g.paths {
			code, en := get(p, "en", g.c)
			if code != 200 {
				t.Logf("skip %s %d", p, code)
				continue
			}
			enT := node8Texts(en)
			_, zh := get(p, "zh", g.c)
			zhT := node8Texts(zh)
			for _, l := range []string{"vi", "fr", "de", "es", "id", "th"} {
				_, b := get(p, l, g.c)
				for s := range node8Texts(b) {
					if enT[s] && node8Word.MatchString(s) && ui8Table()[s][l] != s && (known[s] || !zhT[s]) {
						if left[s] == nil {
							left[s] = map[string]bool{}
						}
						left[s][p+" "+l] = true
					}
				}
			}
		}
	}
	keys := []string{}
	for k := range left {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if node8Allowed[k] {
			continue
		}
		pages := []string{}
		for p := range left[k] {
			pages = append(pages, p)
		}
		sort.Strings(pages)
		t.Errorf("untranslated %q on %v", k, pages)
	}
}
