package instanceweb

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
)

func TestPortalBuyerSSO(t *testing.T) {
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
	for _, q := range []string{
		"INSERT INTO market_seats(seat_ref,buyer_ref,user_id,secret,created_at) VALUES('" + seat + "','b',21,'s',1)",
		"INSERT INTO ide_access(user_id,port,pw_hash,updated_at) VALUES(21,18121,'x',1)",
	} {
		if _, err := a.Store.DB.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	page := func() string {
		req := httptest.NewRequest("GET", "https://node.example.invalid/portal/login", nil)
		req.AddCookie(&http.Cookie{Name: "lang", Value: "zh"})
		rec := httptest.NewRecorder()
		a.ServeHTTP(rec, req)
		return rec.Body.String()
	}
	// One account (owner 2026-11-12): the button is always the sign-in.
	_ = page // /portal/login is the silent entry check now (node_entry_test.go)

	// start: the remember choice travels with the button
	req := httptest.NewRequest("GET", "https://node.example.invalid/portal/login", nil)
	rec := httptest.NewRecorder()
	a.ServeHTTP(rec, req)
	pre := sessCookie(t, rec)
	csrf := a.session(&http.Request{Header: http.Header{"Cookie": {pre.String()}}}).Str("csrf")
	rec = postForm(a, portalSSOStartPath, url.Values{"csrf": {csrf}, "remember": {"1"}}, pre)
	loc, _ := url.Parse(rec.Header().Get("Location"))
	if rec.Code != 303 || loc == nil || loc.Host != "center.test" || loc.Path != buyerSSOCenterPath ||
		loc.Query().Get("instance_id") != "inst-a" || loc.Query().Get("host") != "node.example.invalid" || loc.Query().Get("v") != "2" {
		t.Fatalf("start %d %q", rec.Code, rec.Header().Get("Location"))
	}
	state := loc.Query().Get("state")
	started := sessCookie(t, rec)

	assertion := func(sig string, n string) string {
		exp := a.nowUnix() + 100
		if sig == "" {
			sig = buyerSSOSig(secret, "inst-a", "node.example.invalid", state, seat, exp, n)
		}
		return portalSSOPath + "?" + url.Values{"iid": {"inst-a"}, "state": {state}, "seat": {seat},
			"exp": {strconv.FormatInt(exp, 10)}, "n": {n}, "sig": {sig}}.Encode()
	}
	n1 := strings.Repeat("1", 32)
	if rec := getWith(a, assertion(strings.Repeat("0", 64), n1), started); rec.Header().Get("Location") != "/portal/login" {
		t.Fatalf("bad signature: %q", rec.Header().Get("Location"))
	}
	rec = getWith(a, assertion("", n1), started)
	want := "/portal"
	if rec.Code != 303 || rec.Header().Get("Location") != want {
		t.Fatalf("sign-in: %d %q want %q", rec.Code, rec.Header().Get("Location"), want)
	}
	signed := a.session(&http.Request{Header: http.Header{"Cookie": {sessCookie(t, rec).String()}}})
	if signed.Str("role") != "user" || !truthy(signed.Value("remember")) {
		t.Fatal("session", signed.Map())
	}
	if uid, _ := toInt64(signed.Value("uid")); uid != 21 {
		t.Fatal("uid", uid)
	}
	// the same assertion cannot be used twice
	if rec := getWith(a, assertion("", n1), started); rec.Header().Get("Location") != "/portal/login" {
		t.Fatalf("replay: %q", rec.Header().Get("Location"))
	}
}
