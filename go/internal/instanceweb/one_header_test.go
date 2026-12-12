package instanceweb

import (
	"context"
	"net/http"
	"strings"
	"testing"
)

// Signed-in node pages carry exactly one header (the site header) and no
// old top bar (owner 2026-11-14): the theme toggle mounts only in the site
// header, and the account menu names the buyer, never the mk_… user.
func TestSignedInPagesHaveOneHeader(t *testing.T) {
	a := deskOpenApp(t, "desk_on", false)
	if _, err := a.Store.DB.Exec("UPDATE users SET username='mk_0123456789ab' WHERE id=31"); err != nil {
		t.Fatal(err)
	}
	check := func(name, body string) {
		t.Helper()
		if n := strings.Count(body, `data-ow-chrome="header"`); n != 1 {
			t.Errorf("%s: %d site headers", name, n)
		}
		for _, bad := range []string{`class="topbar"`, `class="topbar-right"`, `class="lang-switch"`} {
			if strings.Contains(body, bad) {
				t.Errorf("%s: old top bar piece %q", name, bad)
			}
		}
		if n := strings.Count(body, `data-ow-nav="theme"`); n != 1 {
			t.Errorf("%s: %d theme slots", name, n)
		}
		if n := strings.Count(body, `data-ow-nav="user"`); n != 1 {
			t.Errorf("%s: %d account menus", name, n)
		}
		// the menu is the chrome's own popover (styled by sitekit, as on the centre)
		if i := strings.Index(body, `data-ow-nav="user"`); i < 0 || !strings.Contains(body[i:min(len(body), i+400)], `<span class="site-language-list">`) {
			t.Errorf("%s: account menu is not the chrome popover", name)
		}
	}
	uc := userCookie(t, a, 31)
	for _, p := range []string{"/portal", "/portal/profile", "/portal/billing"} {
		rec := nodeReq(a, "GET", "https://node.example.invalid"+p+"?lang=zh", []*http.Cookie{uc})
		if rec.Code != 200 {
			t.Fatalf("%s: %d", p, rec.Code)
		}
		body := rec.Body.String()
		check(p, body)
		if strings.Contains(body, "mk_0123456789ab") {
			t.Errorf("%s shows the internal user name", p)
		}
		i := strings.Index(body, `data-ow-nav="user"`)
		if strings.Contains(body[i:i+200], "mk_0123456789ab") || !strings.Contains(body[i:i+200], "我的账号") {
			t.Errorf("%s account label: %s", p, body[i:i+200])
		}
	}
	if _, err := a.Store.DB.Exec("UPDATE users SET email='buyer@example.com' WHERE id=31"); err != nil {
		t.Fatal(err)
	}
	if body := nodeReq(a, "GET", "https://node.example.invalid/portal", []*http.Cookie{uc}).Body.String(); !strings.Contains(body, "<summary>buyer@example.com</summary>") {
		t.Error("account label is not the e-mail")
	}
	row, err := a.Store.Row(context.Background(), "SELECT id,username FROM admins ORDER BY id LIMIT 1")
	if err != nil || row == nil {
		t.Fatalf("admin row: %v", err)
	}
	id, _ := toInt64(row["id"])
	ac := adminCookie(t, a, id, pyStr(row["username"]))
	for _, p := range []string{"/admin/status", "/admin/settings"} {
		rec := nodeReq(a, "GET", "https://node.example.invalid"+p+"?lang=zh", []*http.Cookie{ac})
		if rec.Code != 200 {
			t.Fatalf("%s: %d", p, rec.Code)
		}
		check(p, rec.Body.String())
	}
}
