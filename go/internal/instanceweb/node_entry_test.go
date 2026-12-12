package instanceweb

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
)

// Node entry (owner 2026-11-14): / and /portal/login check the main site
// silently once; the visitor ends in /portal or on the node's main-site page.
func TestNodeEntrySilentCheck(t *testing.T) {
	a := portalUsersApp(t)
	// without main-site settings the page stays
	if rec := pageFor(a, "/", "zh"); rec.Code != 200 {
		t.Fatalf("unconfigured /: %d", rec.Code)
	}
	nodeSSOConfigure(t, a)
	seat := "sco_" + strings.Repeat("e", 32)
	if _, err := a.Store.DB.Exec("INSERT INTO market_seats(seat_ref,buyer_ref,user_id,secret,created_at) VALUES('" + seat + "','b',21,'s',1)"); err != nil {
		t.Fatal(err)
	}
	do := func(path string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
		req := httptest.NewRequest("GET", "https://node.example.invalid"+path, nil)
		req.AddCookie(&http.Cookie{Name: "lang", Value: "zh"})
		for _, c := range cookies {
			req.AddCookie(c)
		}
		rec := httptest.NewRecorder()
		a.ServeHTTP(rec, req)
		return rec
	}
	cookieOf := func(rec *httptest.ResponseRecorder, name string) *http.Cookie {
		for _, c := range rec.Result().Cookies() {
			if c.Name == name {
				return c
			}
		}
		return nil
	}
	detail := "https://center.test/network/node/node.example.invalid?lang=zh"
	for _, path := range []string{"/", "/portal/login"} {
		rec := do(path)
		loc, _ := url.Parse(rec.Header().Get("Location"))
		if rec.Code != 303 || loc.Host != "center.test" || loc.Path != buyerSSOCenterPath || loc.Query().Get("mode") != "silent" || loc.Query().Get("lang") != "zh" {
			t.Fatalf("%s: %d %q", path, rec.Code, rec.Header().Get("Location"))
		}
		probe := cookieOf(rec, entryProbeCookie)
		if probe == nil || probe.MaxAge != entryProbeTTL || !probe.HttpOnly {
			t.Fatalf("%s: no probe cookie", path)
		}
		// second visit in the same browser session: straight to the main-site page
		if rec := do(path, probe); rec.Code != 303 || rec.Header().Get("Location") != detail {
			t.Fatalf("%s again: %d %q", path, rec.Code, rec.Header().Get("Location"))
		}
		// 登录 on the main-site page: the normal sign-in (no silent mode)
		rec = do(path+"?go=1", probe)
		loc, _ = url.Parse(rec.Header().Get("Location"))
		if rec.Code != 303 || loc.Path != buyerSSOCenterPath || loc.Query().Has("mode") {
			t.Fatalf("%s go=1: %d %q", path, rec.Code, rec.Header().Get("Location"))
		}
	}
	back := func(sess *http.Cookie, state string, q url.Values) *httptest.ResponseRecorder {
		return do(portalSSOPath+"?"+q.Encode(), sess)
	}
	start := func() (*http.Cookie, string) {
		rec := do("/")
		loc, _ := url.Parse(rec.Header().Get("Location"))
		return sessCookie(t, rec), loc.Query().Get("state")
	}
	exp := strconv.FormatInt(a.nowUnix()+100, 10)
	// a seat: signed in, then /portal (or the own IDE hop)
	sess, state := start()
	n := strings.Repeat("7", 32)
	rec := back(sess, state, url.Values{"iid": {"inst-a"}, "state": {state}, "seat": {seat}, "exp": {exp}, "n": {n},
		"sig": {buyerSSOSig(signinTestSecret, "inst-a", "node.example.invalid", state, seat, a.nowUnix()+100, n)}})
	if rec.Code != 303 || strings.HasPrefix(rec.Header().Get("Location"), "https://center.test") || strings.HasPrefix(rec.Header().Get("Location"), "/portal/login") {
		t.Fatalf("seat: %d %q", rec.Code, rec.Header().Get("Location"))
	}
	signed := sessCookie(t, rec)
	for _, path := range []string{"/", "/portal/login"} {
		if rec := do(path, signed); rec.Code != 303 || rec.Header().Get("Location") != "/portal" {
			t.Fatalf("signed in %s: %d %q", path, rec.Code, rec.Header().Get("Location"))
		}
	}
	// an account without a node user: the main-site page with the no-seat notice
	sess, state = start()
	n = strings.Repeat("8", 32)
	acct := strings.Repeat("f", 32)
	rec = back(sess, state, url.Values{"iid": {"inst-a"}, "state": {state}, "acct": {acct}, "em": {""}, "exp": {exp}, "n": {n},
		"sig": {buyerAccountSig(signinTestSecret, "inst-a", "node.example.invalid", state, acct, "", a.nowUnix()+100, n)}})
	if loc := rec.Header().Get("Location"); rec.Code != 303 || loc != detail+"&sso=noseat" {
		t.Fatalf("no seat: %d %q", rec.Code, loc)
	}
	// a broken return: the main-site page with the error notice, never the login page
	sess, state = start()
	rec = back(sess, state, url.Values{"iid": {"inst-a"}, "state": {state}, "seat": {seat}, "exp": {exp}, "n": {strings.Repeat("9", 32)}, "sig": {strings.Repeat("0", 64)}})
	if loc := rec.Header().Get("Location"); rec.Code != 303 || loc != detail+"&sso=error" {
		t.Fatalf("bad signature: %d %q", rec.Code, loc)
	}
	// untouched: owner sign-in, health, invite
	for _, path := range []string{"/admin/login", "/healthz", "/invite/nope"} {
		if rec := do(path); rec.Code == 303 && strings.Contains(rec.Header().Get("Location"), "center.test") {
			t.Fatalf("%s redirected to the main site", path)
		}
	}
}
