package instanceweb

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

const signinTestSecret = "abababababababababababababababababababababababababababababababab"

// nodeSSOConfigure stores the centre's node sign-in settings.
func nodeSSOConfigure(t *testing.T, a *App) {
	t.Helper()
	ctx := context.Background()
	for k, v := range map[string]string{kvNodeSSOSecret: signinTestSecret, kvNodeSSOCenter: "https://center.test", kvNodeSSOInstance: "inst-a"} {
		if err := a.Store.KVSet(ctx, k, v, a.nowUnix()); err != nil {
			t.Fatal(err)
		}
	}
	if err := marketTables(ctx, a.Store.DB); err != nil {
		t.Fatal(err)
	}
}

// ssoStart opens /portal/login with cookie c (nil: none) and presses
// 「用 OpenWises 账号登录」; it returns the state and the browser cookie.
func ssoStart(t *testing.T, a *App, c *http.Cookie, remember bool) (string, *http.Cookie) {
	t.Helper()
	page := getWith(a, "/portal/login", c)
	pre := sessCookie(t, page)
	csrf := a.session(&http.Request{Header: http.Header{"Cookie": {pre.String()}}}).Str("csrf")
	f := url.Values{"csrf": {csrf}}
	if remember {
		f.Set("remember", "1")
	}
	rec := postForm(a, portalSSOStartPath, f, pre)
	loc, _ := url.Parse(rec.Header().Get("Location"))
	if rec.Code != 303 || loc == nil || loc.Host != "center.test" || loc.Path != buyerSSOCenterPath || loc.Query().Get("v") != "2" {
		t.Fatalf("start %d %q", rec.Code, rec.Header().Get("Location"))
	}
	return loc.Query().Get("state"), sessCookie(t, rec)
}

func seatAssertion(a *App, state, seat, n string) string {
	exp := a.nowUnix() + 100
	return portalSSOPath + "?" + url.Values{"iid": {"inst-a"}, "state": {state}, "seat": {seat}, "exp": {strconv.FormatInt(exp, 10)}, "n": {n},
		"sig": {buyerSSOSig(signinTestSecret, "inst-a", "node.example.invalid", state, seat, exp, n)}}.Encode()
}

func accountAssertion(a *App, state, acct, em, n string) string {
	exp := a.nowUnix() + 100
	return portalSSOPath + "?" + url.Values{"iid": {"inst-a"}, "state": {state}, "acct": {acct}, "em": {em}, "exp": {strconv.FormatInt(exp, 10)}, "n": {n},
		"sig": {buyerAccountSig(signinTestSecret, "inst-a", "node.example.invalid", state, acct, em, exp, n)}}.Encode()
}

func pageFor(a *App, path, lang string) *httptest.ResponseRecorder {
	req := httptest.NewRequest("GET", "https://node.example.invalid"+path, nil)
	req.AddCookie(&http.Cookie{Name: "lang", Value: lang})
	rec := httptest.NewRecorder()
	a.ServeHTTP(rec, req)
	return rec
}

var (
	passwordFieldRE = regexp.MustCompile(`(?i)<input[^>]+type="password"`)
	priceRE         = regexp.MustCompile(`(?i)plan-card|plan-grid|landing-plans|\b\d+\.\d\d (USD|EUR|GBP)\b|/portal/billing\?offer=|Sign in to purchase|登录后购买`)
)

// The node home and both sign-in pages (owner 2026-11-12): the main
// site's header, no password field, no plans or prices, one main-site
// sign-in, and the home links to the main-site node page.
func TestNodePublicPagesOneAccount(t *testing.T) {
	a := portalUsersApp(t)
	nodeSSOConfigure(t, a)
	old := nodeDirectoryFetch
	nodeDirectoryFetch = func(_ *App, center, host string) (*nodeDirInfo, bool) {
		if center != "https://center.test" || host != "node.example.invalid" {
			return nil, false
		}
		return &nodeDirInfo{TitleZh: "河内", TitleEn: "Hanoi", CityZh: "河内", CityEn: "Hanoi", CountryZh: "越南", CountryEn: "Vietnam", Country: "VN", Online: true, SeatsLeft: 3, SeatsKnown: true}, true
	}
	t.Cleanup(func() { nodeDirectoryFetch = old })
	nodeDir.Lock()
	nodeDir.key = ""
	nodeDir.Unlock()
	pageFor(a, "/", "en") // starts the background directory read
	for i := 0; i < 200; i++ {
		nodeDir.Lock()
		done := nodeDir.ok
		nodeDir.Unlock()
		if done {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	for _, lang := range []string{"zh", "en"} {
		en := lang == "en"
		pick := func(zh, e string) string {
			if en {
				return e
			}
			return zh
		}
		// / and /portal/login are the silent entry check now (node_entry_test.go)
		for _, path := range []string{"/admin/login"} {
			rec := pageFor(a, path, lang)
			body := rec.Body.String()
			if rec.Code != 200 {
				t.Fatalf("%s %s: %d", lang, path, rec.Code)
			}
			for _, want := range []string{`<header class="ow-chrome" data-ow-chrome="header">`, `<span class="owc-word">OpenWises</span>`,
				`href="https://center.test/network/"`, `<summary aria-label="` + pick("语言", "Language") + `">` + pick("中文", "EN") + `</summary>`,
				`>中文</a>`, `>English</a>`, `>Tiếng Việt</a>`, `<footer class="ow-chrome" data-ow-chrome="footer">`} {
				if !strings.Contains(body, want) {
					t.Errorf("%s %s: missing %q", lang, path, want)
				}
			}
			for _, bad := range []string{"AI智慧平台 账号登录", "challenges.cloudflare.com", "cf-turnstile", "passkeys.js",
				`action="/portal/login"`, `action="/admin/login"`, "/portal/register", "/portal/forgot", "/help/admin-password", "/portal/oauth/"} {
				if strings.Contains(body, bad) {
					t.Errorf("%s %s: still has %q", lang, path, bad)
				}
			}
			if passwordFieldRE.MatchString(body) {
				t.Errorf("%s %s: a password field", lang, path)
			}
			markup := regexp.MustCompile(`(?s)<style.*?</style>|<script.*?</script>`).ReplaceAllString(body, "")
			if priceRE.MatchString(markup) {
				t.Errorf("%s %s: plan or price markup: %q", lang, path, priceRE.FindString(markup))
			}
			label := pick("用 OpenWises 账号登录", "Sign in with OpenWises")
			switch path {
			case "/admin/login":
				if !strings.Contains(body, `id="sso-login" href="/admin/sso/start">`+label+`</a>`) {
					t.Errorf("%s admin: no owner sign-in", lang)
				}
				// the owner flow only: no buyer sign-in form on the owner page
				if strings.Contains(body, `action="/portal/sso/start"`) || strings.Contains(body, `id="buyer-sso"`) {
					t.Errorf("%s admin: buyer sign-in on the owner page", lang)
				}
			default:
				// the node card shows no raw node hostname (owner 2026-11-13)
				if strings.Contains(body, `class="ow-node-host"`) {
					t.Errorf("%s %s: node hostname line", lang, path)
				}
				if !strings.Contains(body, `<form class="ow-sso-form" method="post" action="/portal/sso/start">`) ||
					!strings.Contains(body, `id="buyer-sso" type="submit">`+label+`</button>`) ||
					!strings.Contains(body, `name="remember" value="1"`) || !strings.Contains(body, pick("记住我（60 天内免登录）", "Remember me (stay signed in for 60 days)")) {
					t.Errorf("%s %s: no main-site sign-in with remember-me", lang, path)
				}
			}
		}
		// the node home is the silent entry check now (node_entry_test.go)
	}
	// The sidebar pages keep their own shell: no header CSS there.
	if body := pageFor(a, "/healthz", "en").Body.String(); strings.Contains(body, "openwises-site-header") {
		t.Error("header CSS outside the node pages")
	}
}

func TestParseNodeDirectory(t *testing.T) {
	raw := []byte(`{"groups":[{"country":"VN","countryZh":"越南","countryEn":"Vietnam","nodes":[{"domain":"other.example","titleEn":"X"},{"domain":"Node.Example.invalid","titleZh":"河内","titleEn":"Hanoi","cityZh":"河内","cityEn":"Hanoi","avatar":"","state":"available","online":false}]}]}`)
	info, ok := parseNodeDirectory(raw, "node.example.invalid")
	if !ok || info == nil || info.TitleEn != "Hanoi" || info.CountryZh != "越南" || info.Online || info.Country != "VN" {
		t.Fatalf("%+v %v", info, ok)
	}
	if info, ok := parseNodeDirectory(raw, "missing.example"); !ok || info != nil {
		t.Fatal("unlisted node")
	}
	if _, ok := parseNodeDirectory([]byte("<html>"), "x"); ok {
		t.Fatal("bad json accepted")
	}
}

// Node-local sign-in is retired: no password, Google/GitHub, registration,
// initial or own admin password on the node.
func TestRetiredNodeSignIn(t *testing.T) {
	a := portalUsersApp(t)
	page := getWith(a, "/portal/login", nil)
	pre := sessCookie(t, page)
	csrf := a.session(&http.Request{Header: http.Header{"Cookie": {pre.String()}}}).Str("csrf")
	for p, want := range map[string]string{"/portal/login": "/portal/login", "/admin/login": "/admin/login", "/admin/init-password": "/admin/login",
		"/portal/register": "/portal/login", "/portal/oauth/google/start": "/portal/login", "/admin/password": "/admin"} {
		rec := postForm(a, p, url.Values{"csrf": {csrf}, "username": {"ssoa"}, "password": {"Synthetic-pass-1"}}, pre)
		if rec.Code != 303 || rec.Header().Get("Location") != want {
			t.Errorf("POST %s: %d %q", p, rec.Code, rec.Header().Get("Location"))
			continue
		}
		s := a.session(&http.Request{Header: http.Header{"Cookie": {sessCookie(t, rec).String()}}})
		if s.Str("role") != "" || s.Str("error") == "" {
			t.Errorf("POST %s: session %v", p, s.Map())
		}
	}
	for p, want := range map[string]string{"/portal/register": DefaultCenterOrigin + "/account/register", "/admin/init-password": "/admin/login", "/admin/password": "/admin"} {
		if rec := getWith(a, p, nil); rec.Code != 303 || rec.Header().Get("Location") != want {
			t.Errorf("GET %s: %d %q", p, rec.Code, rec.Header().Get("Location"))
		}
	}
	// a session that still had to change the retired initial password is
	// signed out of the admin
	as := NewOMap()
	as.Set("role", "admin")
	as.Set("admin_id", int64(1))
	as.Set("admin_user", "admin")
	as.Set("admin_rev", int64(0))
	as.Set("seen", a.nowUnix())
	as.Set("must_change", int64(1))
	ac, _ := a.Signer.Dumps(as, a.nowUnix())
	if rec := getWith(a, "/admin/plans", &http.Cookie{Name: sessionCookie, Value: ac}); rec.Code != 303 || rec.Header().Get("Location") != "/admin/login" {
		t.Errorf("must_change session: %d %q", rec.Code, rec.Header().Get("Location"))
	}
}

// An invite is accepted with the main-site sign-in: the user is activated
// and bound to that account; no password field anywhere.
func TestInviteAcceptedWithOpenWises(t *testing.T) {
	a := portalUsersApp(t)
	nodeSSOConfigure(t, a)
	t.Cleanup(func() { UsrForget(a) })
	UsrSetGateway(a, &marketGateway{usrUnwiredGateway: usrUnwiredGateway{a}, keys: map[string]string{}})
	a.Settings.SSHEnabled = false
	ctx := context.Background()
	if _, err := a.Store.DB.Exec("INSERT INTO users(id,username,email,status,plan_id,expires_at,password_hash,created_at) VALUES(31,'invitee','','invited',1,9999999999,'',1)"); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Store.DB.Exec("INSERT INTO invites(token,user_id,expires_at,kind) VALUES('tok-invite-1',31,?,'invite')", a.nowUnix()+3600); err != nil {
		t.Fatal(err)
	}
	page := getWith(a, "/invite/tok-invite-1", nil)
	body := page.Body.String()
	if page.Code != 200 || passwordFieldRE.MatchString(body) || !strings.Contains(body, `id="invite-sso" type="submit">用 OpenWises 账号登录</button>`) && !strings.Contains(body, `id="invite-sso" type="submit">Sign in with OpenWises</button>`) {
		t.Fatalf("invite page %d", page.Code)
	}
	pre := sessCookie(t, page)
	csrf := a.session(&http.Request{Header: http.Header{"Cookie": {pre.String()}}}).Str("csrf")
	rec := postForm(a, "/invite/tok-invite-1", url.Values{"csrf": {csrf}, "remember": {"1"}}, pre)
	loc, _ := url.Parse(rec.Header().Get("Location"))
	if rec.Code != 303 || loc == nil || loc.Host != "center.test" || loc.Path != buyerSSOCenterPath {
		t.Fatalf("invite start: %d %q", rec.Code, rec.Header().Get("Location"))
	}
	acct := strings.Repeat("a", 32)
	rec = getWith(a, accountAssertion(a, loc.Query().Get("state"), acct, "", strings.Repeat("8", 32)), sessCookie(t, rec))
	if rec.Code != 303 || rec.Header().Get("Location") != "/portal" {
		t.Fatalf("invite accept: %d %q", rec.Code, rec.Header().Get("Location"))
	}
	s := a.session(&http.Request{Header: http.Header{"Cookie": {sessCookie(t, rec).String()}}})
	if pyStr(s.Value("uid")) != "31" || !truthy(s.Value("remember")) || s.Str("flash") == "" {
		t.Fatalf("session %v", s.Map())
	}
	if u, _ := a.Store.Row(ctx, "SELECT status FROM users WHERE id=31"); pyStr(u["status"]) != "active" {
		t.Fatalf("not activated: %v", u)
	}
	if row, _ := a.Store.Row(ctx, "SELECT user_id,how FROM market_accounts WHERE account_id=?", acct); row == nil || pyStr(row["how"]) != "invite" {
		t.Fatalf("not bound: %v", row)
	}
	// used invite: page says so, no button
	if body := getWith(a, "/invite/tok-invite-1", nil).Body.String(); strings.Contains(body, "invite-sso") {
		t.Fatal("used invite still offers sign-in")
	}
}

// Turnstile protects forms; the main-site sign-in has none, so turning it
// on never blocks 「用 OpenWises 账号登录」 or the owner sign-in.
func TestSSOIgnoresTurnstile(t *testing.T) {
	a := portalUsersApp(t)
	nodeSSOConfigure(t, a)
	ctx := context.Background()
	for k, v := range map[string]string{"turnstile_enabled": "1", "turnstile_site_key": "1x00000000000000000000AA", "turnstile_secret": "1x0000000000000000000000000000000AA"} {
		if err := a.Store.KVSet(ctx, k, v, 1); err != nil {
			t.Fatal(err)
		}
	}
	state, c := ssoStart(t, a, nil, false)
	if state == "" {
		t.Fatal("no state")
	}
	if rec := getWith(a, adminSSOStartPath, c); rec.Code != 303 || !strings.HasPrefix(rec.Header().Get("Location"), "https://center.test/account/nodes/admin-sso?") {
		t.Fatalf("admin start: %d %q", rec.Code, rec.Header().Get("Location"))
	}
}

// A main-site account without a seat here: the node user with the same
// verified email is linked on the first sign-in, then found by account.
func TestAccountAssertionLinksByEmail(t *testing.T) {
	a := portalUsersApp(t)
	nodeSSOConfigure(t, a)
	ctx := context.Background()
	if _, err := a.Store.DB.Exec("UPDATE users SET email='Alice@Example.com' WHERE id=22"); err != nil {
		t.Fatal(err)
	}
	acct := strings.Repeat("d", 32)
	em := accountEmailHash(signinTestSecret, "alice@example.com")

	// no matching user: refused with the buy hint, nothing linked
	state, c := ssoStart(t, a, nil, true)
	other := accountAssertion(a, state, strings.Repeat("e", 32), accountEmailHash(signinTestSecret, "nobody@example.com"), strings.Repeat("1", 32))
	rec := getWith(a, other, c)
	if rec.Code != 303 || rec.Header().Get("Location") != "/portal/login" {
		t.Fatalf("unknown account: %d %q", rec.Code, rec.Header().Get("Location"))
	}
	if s := a.session(&http.Request{Header: http.Header{"Cookie": {sessCookie(t, rec).String()}}}); !strings.Contains(s.Str("error"), "Buy a seat on openwises.com") &&
		!strings.Contains(s.Str("error"), "去 openwises.com 购买席位") {
		t.Fatalf("unknown account message %q", s.Str("error"))
	}

	// tampered email hash: signature fails
	state, c = ssoStart(t, a, nil, true)
	bad := strings.Replace(accountAssertion(a, state, acct, em, strings.Repeat("2", 32)), "em="+em, "em="+strings.Repeat("0", 64), 1)
	if rec := getWith(a, bad, c); rec.Header().Get("Location") != "/portal/login" {
		t.Fatalf("tampered: %q", rec.Header().Get("Location"))
	}

	// verified email match: linked and signed in, remember carried
	state, c = ssoStart(t, a, nil, true)
	rec = getWith(a, accountAssertion(a, state, acct, em, strings.Repeat("3", 32)), c)
	if rec.Code != 303 || rec.Header().Get("Location") == "/portal/login" {
		t.Fatalf("link: %d %q", rec.Code, rec.Header().Get("Location"))
	}
	s := a.session(&http.Request{Header: http.Header{"Cookie": {sessCookie(t, rec).String()}}})
	if uid, _ := toInt64(s.Value("uid")); uid != 22 || s.Str("role") != "user" || !truthy(s.Value("remember")) {
		t.Fatalf("session %v", s.Map())
	}
	if row, _ := a.Store.Row(ctx, "SELECT user_id,how FROM market_accounts WHERE account_id=?", acct); row == nil || pyStr(row["how"]) != "email" {
		t.Fatalf("link row %v", row)
	}

	// later sign-ins find the user by account, even without an email
	if _, err := a.Store.DB.Exec("UPDATE users SET email='' WHERE id=22"); err != nil {
		t.Fatal(err)
	}
	state, c = ssoStart(t, a, nil, false)
	rec = getWith(a, accountAssertion(a, state, acct, "", strings.Repeat("4", 32)), c)
	if s := a.session(&http.Request{Header: http.Header{"Cookie": {sessCookie(t, rec).String()}}}); pyStr(s.Value("uid")) != "22" || truthy(s.Value("remember")) {
		t.Fatalf("by account: %q %v", rec.Header().Get("Location"), s.Map())
	}

	// two users with the same email: ambiguous, never linked
	if _, err := a.Store.DB.Exec("UPDATE users SET email='twin@example.com' WHERE id IN (21)"); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Store.DB.Exec("INSERT INTO users(id,username,email,status,plan_id,expires_at,password_hash,created_at) VALUES(23,'ssoc','twin@example.com','active',1,9999999999,'',1)"); err != nil {
		t.Fatal(err)
	}
	state, c = ssoStart(t, a, nil, false)
	rec = getWith(a, accountAssertion(a, state, strings.Repeat("f", 32), accountEmailHash(signinTestSecret, "twin@example.com"), strings.Repeat("5", 32)), c)
	if rec.Header().Get("Location") != "/portal/login" {
		t.Fatalf("ambiguous email linked: %q", rec.Header().Get("Location"))
	}
}

// The node admin links or unlinks a user by main-site account id.
func TestAdminLinkAccount(t *testing.T) {
	a := portalUsersApp(t)
	nodeSSOConfigure(t, a)
	as := NewOMap()
	as.Set("role", "admin")
	as.Set("admin_id", int64(1))
	as.Set("admin_user", "admin")
	as.Set("admin_rev", int64(0))
	as.Set("seen", a.nowUnix())
	as.Set("csrf", "c")
	ac, _ := a.Signer.Dumps(as, a.nowUnix())
	ck := &http.Cookie{Name: sessionCookie, Value: ac}
	acct := strings.Repeat("9", 32)
	if rec := postForm(a, "/admin/openwises-account", url.Values{"csrf": {"c"}, "uid": {"21"}, "account_id": {"nothex"}}, ck); rec.Code != 303 {
		t.Fatalf("bad id: %d", rec.Code)
	}
	if row, _ := a.Store.Row(context.Background(), "SELECT * FROM market_accounts"); row != nil {
		t.Fatal("bad id stored")
	}
	if rec := postForm(a, "/admin/openwises-account", url.Values{"csrf": {"c"}, "uid": {"21"}, "account_id": {acct}}, ck); rec.Code != 303 || rec.Header().Get("Location") != "/admin/users/21" {
		t.Fatalf("link: %d %q", rec.Code, rec.Header().Get("Location"))
	}
	state, c := ssoStart(t, a, nil, false)
	rec := getWith(a, accountAssertion(a, state, acct, "", strings.Repeat("6", 32)), c)
	if s := a.session(&http.Request{Header: http.Header{"Cookie": {sessCookie(t, rec).String()}}}); pyStr(s.Value("uid")) != "21" {
		t.Fatalf("linked sign-in: %q", rec.Header().Get("Location"))
	}
	if rec := postForm(a, "/admin/openwises-account", url.Values{"csrf": {"c"}, "uid": {"21"}, "account_id": {""}}, ck); rec.Code != 303 {
		t.Fatalf("unlink: %d", rec.Code)
	}
	if row, _ := a.Store.Row(context.Background(), "SELECT * FROM market_accounts"); row != nil {
		t.Fatal("unlink kept the row")
	}
	// not an admin: refused
	if rec := postForm(a, "/admin/openwises-account", url.Values{"csrf": {"c"}, "uid": {"21"}, "account_id": {acct}}, &http.Cookie{Name: "x", Value: "y"}); rec.Code == 303 && rec.Header().Get("Location") == "/admin/users/21" {
		t.Fatal("anonymous link accepted")
	}
}
