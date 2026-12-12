package instanceweb

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
)

func adminCookie(t *testing.T, a *App, id int64, name string) *http.Cookie {
	t.Helper()
	as := NewOMap()
	as.Set("role", "admin")
	as.Set("admin_id", id)
	as.Set("admin_user", name)
	rev, _ := a.admRevision(context.Background(), id)
	as.Set("admin_rev", rev)
	as.Set("seen", a.nowUnix())
	as.Set("csrf", "c")
	ac, _ := a.Signer.Dumps(as, a.nowUnix())
	return &http.Cookie{Name: sessionCookie, Value: ac}
}

// The centre lookup: signed with the node key, the email lower-cased.
func TestLookupAccountByEmailRequest(t *testing.T) {
	a := portalUsersApp(t)
	nodeSSOConfigure(t, a)
	var got url.Values
	a.HTTP = &http.Client{Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
		b, _ := io.ReadAll(r.Body)
		got, _ = url.ParseQuery(string(b))
		if r.Method != "POST" || r.URL.String() != "https://center.test/account/nodes/email-lookup" {
			t.Errorf("request %s %s", r.Method, r.URL)
		}
		body, code := `{"account_id":"`+strings.Repeat("c", 32)+`"}`, 200
		if got.Get("email") != "bob@example.com" {
			body, code = `{"error":"no_account"}`, 404
		}
		return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{}}, nil
	})}
	id, err := lookupAccountByEmail(a, context.Background(), " Bob@Example.com ")
	if err != nil || id != strings.Repeat("c", 32) {
		t.Fatalf("%q %v", id, err)
	}
	ts, _ := strconv.ParseInt(got.Get("ts"), 10, 64)
	if got.Get("instance_id") != "inst-a" || got.Get("sig") != emailLookupSig(signinTestSecret, "inst-a", "bob@example.com", ts) {
		t.Fatalf("form %v", got)
	}
	if id, err := lookupAccountByEmail(a, context.Background(), "nobody@example.com"); err != nil || id != "" {
		t.Fatalf("unknown: %q %v", id, err)
	}
}

type rtFunc func(*http.Request) (*http.Response, error)

func (f rtFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// Co-admins are cancelled (owner 2026-11-13): no admins page or routes,
// no co-admin sign-in button, and a row left by the short co-admin release
// neither signs in nor keeps a session. The owner still signs in through
// the main site.
func TestCoAdminsCancelled(t *testing.T) {
	a := portalUsersApp(t)
	nodeSSOConfigure(t, a)
	ctx := context.Background()
	owner, err := a.ensureSSOAdmin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	oid, _ := toInt64(owner["id"])
	ck := adminCookie(t, a, oid, pyStr(owner["username"]))
	if rec := getWith(a, "/admin/plans", ck); rec.Code != 200 {
		t.Fatalf("owner admin page: %d", rec.Code)
	}
	for _, p := range []string{"/admin/admins"} {
		if rec := getWith(a, p, ck); rec.Code != 404 {
			t.Errorf("GET %s: %d", p, rec.Code)
		}
	}
	for _, p := range []string{"/admin/admins", "/admin/admins/1/remove"} {
		if rec := postForm(a, p, url.Values{"csrf": {"c"}, "account": {"co@example.com"}}, ck); rec.Code != 404 && rec.Code != 405 {
			t.Errorf("POST %s: %d", p, rec.Code)
		}
	}
	if page := getWith(a, "/admin/plans", ck).Body.String(); strings.Contains(page, `href="/admin/admins"`) {
		t.Error("admin nav still links the admins page")
	}
	login := getWith(a, "/admin/login", nil)
	body := login.Body.String()
	if strings.Contains(body, "coadmin-sso") || strings.Contains(body, "共同管理员") || strings.Contains(body, `name="as"`) {
		t.Fatal("co-admin sign-in still offered")
	}
	if !strings.Contains(body, `href="/admin/sso/start"`) || !strings.Contains(body, `href="/portal/login"`) {
		t.Fatal("owner sign-in or user sign-in link missing")
	}
	// a row from the co-admin release: its session ends, its sign-in is a user sign-in
	co := strings.Repeat("e", 32)
	now := a.nowUnix()
	res, err := a.Store.DB.ExecContext(ctx, "INSERT INTO admins (username, password_hash, status, must_change, created_at, updated_at) VALUES ('co@example.com', ?, 'active', 0, ?, ?)", coAdminHashPrefix+co, now, now)
	if err != nil {
		t.Fatal(err)
	}
	cid, _ := res.LastInsertId()
	if rec := getWith(a, "/admin/plans", adminCookie(t, a, cid, "co@example.com")); rec.Code != 303 || rec.Header().Get("Location") != "/admin/login" {
		t.Fatalf("co-admin session: %d %q", rec.Code, rec.Header().Get("Location"))
	}
	pre := sessCookie(t, login)
	csrf := a.session(&http.Request{Header: http.Header{"Cookie": {pre.String()}}}).Str("csrf")
	rec := postForm(a, portalSSOStartPath, url.Values{"csrf": {csrf}, "as": {"admin"}}, pre)
	loc, _ := url.Parse(rec.Header().Get("Location"))
	if loc == nil || loc.Query().Has("want") || loc.Query().Get("state") == "" {
		t.Fatalf("start %q", rec.Header().Get("Location"))
	}
	rec = getWith(a, accountAssertion(a, loc.Query().Get("state"), co, "", strings.Repeat("9", 32)), sessCookie(t, rec))
	if l := rec.Header().Get("Location"); strings.HasPrefix(l, "/admin") {
		t.Fatalf("co-admin account reached the admin: %d %q", rec.Code, l)
	}
	if s := a.session(&http.Request{Header: http.Header{"Cookie": {sessCookie(t, rec).String()}}}); s.Str("role") == "admin" {
		t.Fatal("admin session issued")
	}
}

// The user page links a user by verified email (centre lookup) and shows
// the link with an unlink button.
func TestUserPageLinkByEmail(t *testing.T) {
	a := portalUsersApp(t)
	nodeSSOConfigure(t, a)
	ctx := context.Background()
	acct := strings.Repeat("b", 32)
	old := lookupAccountByEmail
	lookupAccountByEmail = func(_ *App, _ context.Context, email string) (string, error) { return acct, nil }
	t.Cleanup(func() { lookupAccountByEmail = old })
	owner, _ := a.ensureSSOAdmin(ctx)
	oid, _ := toInt64(owner["id"])
	ck := adminCookie(t, a, oid, pyStr(owner["username"]))
	page := getWith(a, "/admin/users/21", ck).Body.String()
	if !strings.Contains(page, `id="ow-link"`) || !strings.Contains(page, `name="account"`) {
		t.Fatal("no link card")
	}
	if rec := postForm(a, "/admin/openwises-account", url.Values{"csrf": {"c"}, "uid": {"21"}, "account": {"u@example.com"}}, ck); rec.Code != 303 {
		t.Fatalf("link: %d", rec.Code)
	}
	if row, _ := a.userAccountLink(ctx, 21); row == nil || pyStr(row["account_id"]) != acct {
		t.Fatalf("link row %v", row)
	}
	page = getWith(a, "/admin/users/21", ck).Body.String()
	if !strings.Contains(page, "<code>"+acct+"</code>") {
		t.Fatal("link not shown")
	}
}
