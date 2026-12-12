package instanceweb

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"openwises/platform/internal/modproxy"
)

// The API grant comes only on a valid signed assertion, is refreshed at
// every sign-in (missing = off), and decides whether the portal shows the
// API tab at all.
func TestAPIAccessFromSignInAndPortal(t *testing.T) {
	a := portalUsersApp(t)
	ctx := context.Background()
	secret := strings.Repeat("ab", 32)
	for k, v := range map[string]string{kvNodeSSOSecret: secret, kvNodeSSOCenter: "https://center.test", kvNodeSSOInstance: "inst-a"} {
		if err := a.Store.KVSet(ctx, k, v, a.nowUnix()); err != nil {
			t.Fatal(err)
		}
	}
	if err := marketTables(ctx, a.Store.DB); err != nil {
		t.Fatal(err)
	}
	seat := "sco_" + strings.Repeat("c", 32)
	if _, err := a.Store.DB.Exec("INSERT INTO market_seats(seat_ref,buyer_ref,user_id,secret,created_at) VALUES('" + seat + "','b',21,'s',1)"); err != nil {
		t.Fatal(err)
	}
	nonceN := 0
	signIn := func(extra func(state, n string) url.Values) *http.Cookie {
		t.Helper()
		req := httptest.NewRequest("GET", "https://node.example.invalid/portal/login", nil)
		rec := httptest.NewRecorder()
		a.ServeHTTP(rec, req)
		pre := sessCookie(t, rec)
		csrf := a.session(&http.Request{Header: http.Header{"Cookie": {pre.String()}}}).Str("csrf")
		rec = postForm(a, portalSSOStartPath, url.Values{"csrf": {csrf}}, pre)
		loc, _ := url.Parse(rec.Header().Get("Location"))
		state := loc.Query().Get("state")
		started := sessCookie(t, rec)
		nonceN++
		n := fmt.Sprintf("%032d", nonceN)
		exp := a.nowUnix() + 100
		q := url.Values{"iid": {"inst-a"}, "state": {state}, "seat": {seat}, "exp": {strconv.FormatInt(exp, 10)}, "n": {n},
			"sig": {buyerSSOSig(secret, "inst-a", "node.example.invalid", state, seat, exp, n)}}
		if extra != nil {
			for k, v := range extra(state, n) {
				q[k] = v
			}
		}
		rec = getWith(a, portalSSOPath+"?"+q.Encode(), started)
		if rec.Code != 303 || rec.Header().Get("Location") == "/portal/login" {
			t.Fatalf("sign-in failed: %d %q", rec.Code, rec.Header().Get("Location"))
		}
		return sessCookie(t, rec)
	}
	grant := func() string { v, _, _ := a.Store.KVGet(ctx, modproxy.APIAccessKey(21)); return v }
	portal := func(ck *http.Cookie) string {
		req := httptest.NewRequest("GET", "https://node.example.invalid/portal", nil)
		req.AddCookie(ck)
		rec := httptest.NewRecorder()
		a.ServeHTTP(rec, req)
		return rec.Body.String()
	}

	// no grant on the assertion: off, and no API tab or panel at all
	ck := signIn(nil)
	if grant() != "0" {
		t.Fatalf("grant %q without api=1", grant())
	}
	if p := portal(ck); strings.Contains(p, `id="tab-api"`) || strings.Contains(p, `id="panel-api"`) || strings.Contains(p, "API 接口") {
		t.Fatal("API tab shown without access")
	}
	// a forged grant is ignored
	signIn(func(state, n string) url.Values { return url.Values{"api": {"1"}, "asig": {strings.Repeat("0", 64)}} })
	if grant() != "0" {
		t.Fatal("forged grant accepted")
	}
	// a valid grant turns it on and the tab appears
	ck = signIn(func(state, n string) url.Values {
		return url.Values{"api": {"1"}, "asig": {modproxy.APIAccessSig(secret, "inst-a", "node.example.invalid", state, n)}}
	})
	if grant() != "1" {
		t.Fatal("valid grant not stored")
	}
	if p := portal(ck); !strings.Contains(p, `id="tab-api"`) || !strings.Contains(p, `id="panel-api"`) {
		t.Fatal("API tab missing with access")
	}
	// next sign-in without the grant (turned off on the main site): off again
	signIn(nil)
	if grant() != "0" {
		t.Fatal("grant not withdrawn at the next sign-in")
	}
	// site language: signed lang is stored, forged or missing leaves it
	lang := func() string {
		row, _ := a.Store.Row(ctx, "SELECT lang FROM users WHERE id=21")
		return pyStr(row["lang"])
	}
	signIn(func(state, n string) url.Values {
		return url.Values{"lang": {"en"}, "lsig": {ssoLangSig(secret, "inst-a", "node.example.invalid", state, n, "en")}}
	})
	if lang() != "en" {
		t.Fatalf("lang %q, want en", lang())
	}
	signIn(func(state, n string) url.Values { return url.Values{"lang": {"zh"}, "lsig": {strings.Repeat("0", 64)}} })
	if lang() != "en" {
		t.Fatal("forged lang applied")
	}
	signIn(nil)
	if lang() != "en" {
		t.Fatal("missing lang changed the user")
	}
	signIn(func(state, n string) url.Values {
		return url.Values{"lang": {"zh"}, "lsig": {ssoLangSig(secret, "inst-a", "node.example.invalid", state, n, "zh")}}
	})
	if lang() != "zh" {
		t.Fatal("zh not applied")
	}
	// enterprise switch (1.0.16): signed methods=all shows every way in on a
	// Desktop-only node; forged or missing turns it off
	a.PortalDesktopOnly = true
	if p := portal(signIn(nil)); strings.Contains(p, `id="panel-web"`) {
		t.Fatal("browser IDE shown on a Desktop-only node")
	}
	ck = signIn(func(state, n string) url.Values {
		return url.Values{"methods": {"all"}, "msig": {ssoMethodsSig(secret, "inst-a", "node.example.invalid", state, n)}}
	})
	if p := portal(ck); !strings.Contains(p, `id="panel-web"`) {
		t.Fatal("enterprise account does not see the browser IDE")
	}
	if p := portal(signIn(func(state, n string) url.Values {
		return url.Values{"methods": {"all"}, "msig": {strings.Repeat("0", 64)}}
	})); strings.Contains(p, `id="panel-web"`) {
		t.Fatal("forged enterprise switch accepted")
	}
}

func TestMarketKeyGuideHidesAPIWithoutAccess(t *testing.T) {
	a := portalUsersApp(t)
	ctx := context.Background()
	off := a.marketKeyGuide(ctx, false, int64(0), "sk-ow-test", false)
	on := a.marketKeyGuide(ctx, false, int64(0), "sk-ow-test", true)
	if strings.Contains(off, "<strong>API</strong>") || strings.Contains(off, "mk-curl") || !strings.Contains(off, "sk-ow-test") {
		t.Fatal("API section shown without access")
	}
	if !strings.Contains(on, "<strong>API</strong>") || !strings.Contains(on, "mk-curl") {
		t.Fatal("API section missing with access")
	}
}

// grantAPIAll gives every user the platform admin's API grant, for tests
// of the API pages themselves.
func grantAPIAll(t *testing.T, a *App) {
	t.Helper()
	rows, err := a.Store.Rows(context.Background(), "SELECT id FROM users")
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		id, _ := toInt64(r["id"])
		if err := a.Store.KVSet(context.Background(), modproxy.APIAccessKey(id), "1", 1); err != nil {
			t.Fatal(err)
		}
	}
}
