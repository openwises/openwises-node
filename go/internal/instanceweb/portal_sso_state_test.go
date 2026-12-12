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

// Several starts keep their own states (another tab or a double click does
// not break the first sign-in), and a lost state retries the sign-in once
// before the login page shows an error (owner 2026-11-14).
func TestPortalBuyerSSOStates(t *testing.T) {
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
	seat := "sco_" + strings.Repeat("d", 32)
	if _, err := a.Store.DB.Exec("INSERT INTO market_seats(seat_ref,buyer_ref,user_id,secret,created_at) VALUES('" + seat + "','b',21,'s',1)"); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("GET", "https://node.example.invalid/portal/login", nil)
	rec := httptest.NewRecorder()
	a.ServeHTTP(rec, req)
	c := sessCookie(t, rec)
	csrf := a.session(&http.Request{Header: http.Header{"Cookie": {c.String()}}}).Str("csrf")
	start := func() string {
		rec := postForm(a, portalSSOStartPath, url.Values{"csrf": {csrf}}, c)
		loc, _ := url.Parse(rec.Header().Get("Location"))
		c = sessCookie(t, rec)
		return loc.Query().Get("state")
	}
	first, second := start(), start()
	if first == second {
		t.Fatal("same state twice")
	}
	n := 0
	back := func(state string) *httptest.ResponseRecorder {
		n++
		exp := a.nowUnix() + 100
		nonce := strings.Repeat(strconv.Itoa(n%10), 32)
		q := url.Values{"iid": {"inst-a"}, "state": {state}, "seat": {seat}, "exp": {strconv.FormatInt(exp, 10)}, "n": {nonce},
			"sig": {buyerSSOSig(secret, "inst-a", "node.example.invalid", state, seat, exp, nonce)}}
		rec := getWith(a, portalSSOPath+"?"+q.Encode(), c)
		if sc := rec.Result().Cookies(); len(sc) > 0 {
			c = sessCookie(t, rec)
		}
		return rec
	}
	// the first start still signs in after a second start
	if rec := back(first); rec.Code != 303 || strings.HasPrefix(rec.Header().Get("Location"), "/portal/login") {
		t.Fatalf("first state after a second start: %d %q", rec.Code, rec.Header().Get("Location"))
	}
	// an unknown state: one automatic retry to the centre, then the login page
	rec = back(strings.Repeat("e", 32))
	if loc, _ := url.Parse(rec.Header().Get("Location")); rec.Code != 303 || loc.Host != "center.test" {
		t.Fatalf("no retry: %d %q", rec.Code, rec.Header().Get("Location"))
	}
	rec = back(strings.Repeat("f", 32))
	if rec.Header().Get("Location") != "/portal/login" {
		t.Fatalf("second failure: %q", rec.Header().Get("Location"))
	}
}
