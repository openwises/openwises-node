package instanceweb

import (
	"context"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"openwises/platform/internal/nodesitekit"
)

// Node admin redesign (node 1.0.38, 2026-12-11): every node page, signed
// in or not, carries the shared design system (nodesitekit.DesignHead: the
// byte copy of shared/ui/chrome/design-system.css plus the node adapter)
// and none of the retired legacy shell classes: the sidebar with its own
// logo, the hamburger and scrim, and the gradient stat icons. The signed-in
// pages show the places as one row of tabs under the site header.
var retiredNodeClasses = regexp.MustCompile(`class="(?:[^"]* )?(sidebar|brand|brand-logo|brand-name|nav-foot|hamburger|scrim|stat-icon|si-teal|si-blue|si-amber|si-emerald)(?: [^"]*)?"|toggleNav\(`)

var htmlIDRE = regexp.MustCompile(` id="([^"{}]+)"`)

func TestNodePagesOnDesignSystem(t *testing.T) {
	a := portalUsersApp(t)
	nodeSSOConfigure(t, a)
	owner, err := a.ensureSSOAdmin(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	oid, _ := toInt64(owner["id"])
	if _, err := a.Store.DB.Exec("INSERT INTO users(id,username,email,status,plan_id,expires_at,password_hash,created_at) VALUES(7,'m','m@example.invalid','active',NULL,9999999999,'MOCK_HASH_654321',1)"); err != nil {
		t.Fatal(err)
	}
	head := sitekit.DesignHead()
	admin := []string{"/admin", "/admin/status", "/admin/settings", "/admin/settings/smtp", "/admin/settings/login", "/admin/settings/payments",
		"/admin/plans", "/admin/upstreams", "/admin/upstream-auth", "/admin/users/7", "/admin/usage", "/admin/requests", "/admin/api-access",
		"/admin/review/content", "/admin/review/prompt", "/admin/software", "/admin/guide", "/admin/messages", "/admin/registrations",
		"/admin/audit", "/admin/feedback", "/admin/channels", "/admin/server"}
	portal := []string{"/portal", "/portal/profile", "/portal/billing", "/portal/messages", "/portal/desktop/devices", "/portal/files"}
	public := []string{"/", "/portal/login", "/admin/login"}
	// visitors: a node without SSO shows its own landing and sign-in pages
	pub := portalUsersApp(t)
	for _, w := range []struct {
		app    *App
		cookie *http.Cookie
		paths  []string
		tabs   bool
	}{
		{a, adminCookie(t, a, oid, pyStr(owner["username"])), admin, true},
		{a, userCookie(t, a, 7), portal, true},
		{pub, nil, public, false},
	} {
		for _, lang := range []string{"zh", "en"} {
			for _, path := range w.paths {
				req := httptest.NewRequest("GET", "https://node.example.invalid"+path, nil)
				req.AddCookie(&http.Cookie{Name: "lang", Value: lang})
				if w.cookie != nil {
					req.AddCookie(w.cookie)
				}
				rec := httptest.NewRecorder()
				w.app.ServeHTTP(rec, req)
				if rec.Code != http.StatusOK {
					t.Errorf("%s %s: %d", lang, path, rec.Code)
					continue
				}
				body := rec.Body.String()
				if strings.Count(body, `<style data-ow-ds="css">`) != 1 || !strings.Contains(body, head) {
					t.Errorf("%s %s: design system CSS missing", lang, path)
				}
				if i, j := strings.Index(body, head), strings.Index(body, "</head>"); i < 0 || j < 0 || i > j {
					t.Errorf("%s %s: design system is not in <head>", lang, path)
				}
				if m := retiredNodeClasses.FindString(body); m != "" {
					t.Errorf("%s %s: retired legacy markup %q", lang, path, m)
				}
				// one element per id (a duplicated card id left an unclosed card around the page end)
				seen := map[string]bool{}
				for _, m := range htmlIDRE.FindAllStringSubmatch(body, -1) {
					if seen[m[1]] {
						t.Errorf("%s %s: id %q twice", lang, path, m[1])
					}
					seen[m[1]] = true
				}
				if w.tabs && strings.Count(body, `<div class="ow-node-tabs">`) != 1 {
					t.Errorf("%s %s: no tab row under the header", lang, path)
				}
			}
		}
	}
}
