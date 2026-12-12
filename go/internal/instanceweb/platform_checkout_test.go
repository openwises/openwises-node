package instanceweb

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const platformTestURL = "https://openwises.com/seat-checkout"

// platformApp: publicOffersApp (alice = user 1, active on plan 2
// until far future; offers 1,2,3,5 public) with a hand-off dir and a
// fresh checkout.json saying available.
func platformApp(t *testing.T) *App {
	t.Helper()
	a := publicOffersApp(t)
	setPlanVisibility(t, a, "entrance")
	a.PlatformCheckout = PlatformCheckoutAuto
	a.PlatformOrdersDir = t.TempDir()
	writeCheckout(t, a, true, platformTestURL)
	return a
}

func writeCheckout(t *testing.T, a *App, available bool, u string) {
	t.Helper()
	raw, _ := json.Marshal(map[string]any{"schema_version": 1, "available": available, "url": u, "instance_id": "inst-1"})
	if err := os.WriteFile(filepath.Join(a.PlatformOrdersDir, platformCheckoutName), raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func userCookie(t *testing.T, a *App, uid int64) *http.Cookie {
	t.Helper()
	u, err := a.Store.Row(context.Background(), "SELECT id,password_hash FROM users WHERE id=?", uid)
	if err != nil || u == nil {
		t.Fatalf("user %d: %v", uid, err)
	}
	s := NewOMap()
	s.Set("role", "user")
	s.Set("uid", u["id"])
	s.Set("pw", last12(pyStr(u["password_hash"])))
	s.Set("csrf", "c")
	v, _ := a.Signer.Dumps(s, a.nowUnix())
	return &http.Cookie{Name: sessionCookie, Value: v}
}

func postForm(a *App, path string, form url.Values, c *http.Cookie) *httptest.ResponseRecorder {
	req := httptest.NewRequest("POST", "https://node.example.invalid"+path, strings.NewReader(form.Encode()))
	req.RemoteAddr = "testclient:50000"
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(c)
	rec := httptest.NewRecorder()
	a.ServeHTTP(rec, req)
	return rec
}

func TestPlatformCheckoutAvailability(t *testing.T) {
	a := platformApp(t)
	if u, iid, ok := a.platformCheckout(); !ok || u != platformTestURL || iid != "inst-1" {
		t.Fatalf("fresh: %q %q %v", u, iid, ok)
	}
	offers := a.platformOffers(context.Background())
	for _, id := range []string{"1", "2", "3", "5"} {
		if offers[id] == nil {
			t.Errorf("offer %s not sold through the platform", id)
		}
	}
	if offers["6"] != nil || offers["7"] != nil {
		t.Fatal("non-public offer sold through the platform")
	}
	path := filepath.Join(a.PlatformOrdersDir, platformCheckoutName)
	old := a.Now().Add(-PlatformCheckoutFresh - time.Minute)
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := a.platformCheckout(); ok {
		t.Fatal("stale checkout.json used (agent stopped)")
	}
	for name, set := range map[string]func(){
		"unavailable": func() { writeCheckout(t, a, false, platformTestURL) },
		"http url":    func() { writeCheckout(t, a, true, "http://openwises.com/seat-checkout") },
		"other path":  func() { writeCheckout(t, a, true, "https://openwises.com/evil") },
		"query":       func() { writeCheckout(t, a, true, platformTestURL+"?x=1") },
		"flag off":    func() { writeCheckout(t, a, true, platformTestURL); a.PlatformCheckout = PlatformCheckoutOff },
	} {
		set()
		if _, _, ok := a.platformCheckout(); ok {
			t.Errorf("%s: platform checkout used", name)
		}
		a.PlatformCheckout = PlatformCheckoutAuto
	}
	// after_login: nothing is public, so nothing goes to the platform.
	writeCheckout(t, a, true, platformTestURL)
	setPlanVisibility(t, a, "after_login")
	if len(a.platformOffers(context.Background())) != 0 {
		t.Fatal("private plans sold through the platform")
	}
}

func TestPlatformCheckoutBuyButton(t *testing.T) {
	a := platformApp(t)
	c := userCookie(t, a, 1)
	// Owner 2026-11-12: seats are bought on openwises.com only; the node
	// billing page lists no plans or prices, it links to the main site.
	// The checkout endpoint keeps working for links already handed out.
	page := serve(a, "GET", "/portal/billing", c, &http.Cookie{Name: "lang", Value: "en"}).Body.String()
	if strings.Contains(page, `class="plan-card"`) || strings.Contains(page, `name="provider" value="platform"`) || !strings.Contains(page, "Buy a seat on openwises.com") {
		t.Fatalf("node billing page still sells plans: %s", page)
	}
	// the retired node checkout sends old links and forms to this node's
	// page on openwises.com (seats are sold only there)
	rec := postForm(a, "/portal/billing/checkout", url.Values{"csrf": {"c"}, "offer_id": {"2"}, "provider": {"stripe"}, "confirm": {"yes"}}, c)
	if rec.Code != 303 || rec.Header().Get("Location") != "https://openwises.com/network/node/node.example.invalid?lang=en" {
		t.Fatalf("checkout: %d %q", rec.Code, rec.Header().Get("Location"))
	}
	if g := serve(a, "GET", "/portal/billing/checkout", c); g.Code != 303 || !strings.HasPrefix(g.Header().Get("Location"), "https://openwises.com/network/node/node.example.invalid?lang=") {
		t.Fatalf("GET checkout: %d %q", g.Code, g.Header().Get("Location"))
	}
	var n int
	_ = a.Store.DB.QueryRow("SELECT count(*) FROM payment_orders WHERE provider<>'stripe' OR id<>'o1'").Scan(&n)
	if n != 0 {
		t.Fatal("platform redirect created a local order")
	}
	// Flag off: the old merchant page and path, byte-identical buttons.
	a.PlatformCheckout = PlatformCheckoutOff
	page = serve(a, "GET", "/portal/billing", c, &http.Cookie{Name: "lang", Value: "en"}).Body.String()
	if strings.Contains(page, "Pay via OpenWises") {
		t.Fatal("platform button with the flag off")
	}
	rec = postForm(a, "/portal/billing/checkout", url.Values{"csrf": {"c"}, "offer_id": {"2"}, "provider": {"stripe"}, "confirm": {"yes"}}, c)
	if !strings.HasPrefix(rec.Header().Get("Location"), "https://openwises.com/network/node/") {
		t.Fatal("flag off: the node sells again")
	}
	// Return page: flash back on billing.
	a.PlatformCheckout = PlatformCheckoutAuto
	rec = serve(a, "GET", "/portal/billing/platform-return?result=success", c)
	if rec.Code != 303 || rec.Header().Get("Location") != "/portal/billing" {
		t.Fatalf("return: %d %q", rec.Code, rec.Header().Get("Location"))
	}
}

func seatRefN(n string) string { return "sco_" + strings.Repeat(n, 32/len(n)) }

func grantOrder(ref, seat string, offer, plan int64, buyer string, periodEnd int64) PlatformOrder {
	return PlatformOrder{OrderRef: ref, Kind: "grant", SeatRef: seat, OfferID: offer, PlanID: plan, Seats: 1, Period: "month",
		BuyerRef: buyer, PriceMinor: 2250, Currency: "USD", PaidAt: 1, PeriodEnd: periodEnd}
}

func userExpiry(t *testing.T, a *App, uid int64) int64 {
	t.Helper()
	u, err := a.Store.Row(context.Background(), "SELECT expires_at FROM users WHERE id=?", uid)
	if err != nil || u == nil {
		t.Fatal(err)
	}
	n, _ := toInt64(u["expires_at"])
	return n
}

func TestPlatformGrantRenewalIdempotent(t *testing.T) {
	a := platformApp(t)
	ctx := context.Background()
	now := a.nowUnix()
	if _, err := a.Store.DB.Exec("UPDATE users SET expires_at=? WHERE id=1", now+86400); err != nil {
		t.Fatal(err)
	}
	seat := seatRefN("5")
	first := grantOrder(seatRefN("a1"), seat, 2, 2, "1", now+30*86400)
	if state, err := a.ApplyPlatformOrder(ctx, first); err != nil || state != "applied" {
		t.Fatalf("grant: %q %v", state, err)
	}
	// Seat expiry 2026-11-12: a renewing seat runs RenewalWaitSeconds
	// past the paid end (no gap before Stripe's renewal charge).
	if got := userExpiry(t, a, 1); got != now+30*86400+RenewalWaitSeconds {
		t.Fatalf("expiry %d, want the paid period end + renewal wait %d", got, now+30*86400+RenewalWaitSeconds)
	}
	// Redelivery: duplicate, no change.
	for i := 0; i < 2; i++ {
		if state, _ := a.ApplyPlatformOrder(ctx, first); state != "duplicate" {
			t.Fatalf("redelivery %q", state)
		}
	}
	// Renewal: a new delivery ref of the same seat, next period end.
	renewal := grantOrder(seatRefN("a2"), seat, 2, 2, "1", now+60*86400)
	if state, _ := a.ApplyPlatformOrder(ctx, renewal); state != "applied" || userExpiry(t, a, 1) != now+60*86400+RenewalWaitSeconds {
		t.Fatalf("renewal %q %d", state, userExpiry(t, a, 1))
	}
	sub, _ := a.Store.Row(ctx, "SELECT user_id,customer_id,state,cancel_at_period_end FROM payment_subscriptions WHERE id=?", seat)
	if sub == nil || pyStr(sub["customer_id"]) != "platform" || pyStr(sub["state"]) != "active" {
		t.Fatalf("seat row %v", sub)
	}
	row, _ := a.Store.Row(ctx, "SELECT provider,kind,interval,provider_ref,state FROM payment_orders WHERE id=?", renewal.OrderRef)
	if pyStr(row["provider"]) != "platform" || pyStr(row["kind"]) != "subscription" || pyStr(row["provider_ref"]) != seat || pyStr(row["state"]) != "applied" {
		t.Fatalf("order row %v", row)
	}
	// Another plan than the user's: paid_review.
	if state, _ := a.ApplyPlatformOrder(ctx, grantOrder(seatRefN("b1"), seatRefN("6"), 1, 1, "1", now+30*86400)); state != "paid_review" {
		t.Fatalf("other plan %q", state)
	}
	// Unknown / malformed buyer, unknown kind: rejected, nothing stored.
	for _, o := range []PlatformOrder{grantOrder(seatRefN("c1"), seatRefN("7"), 2, 2, "99", now+86400), grantOrder(seatRefN("c2"), seatRefN("7"), 2, 2, "01", now+86400)} {
		if state, err := a.ApplyPlatformOrder(ctx, o); err != nil || state != "rejected" {
			t.Fatalf("buyer %q: %q %v", o.BuyerRef, state, err)
		}
	}
	bad := first
	bad.Kind = "upgrade"
	if state, _ := a.ApplyPlatformOrder(ctx, bad); state != "rejected" {
		t.Fatal("unknown kind accepted")
	}
}

func TestPlatformRevokeAndCancelRenewal(t *testing.T) {
	a := platformApp(t)
	ctx := context.Background()
	now := a.nowUnix()
	if _, err := a.Store.DB.Exec("UPDATE users SET expires_at=? WHERE id=1", now+86400); err != nil {
		t.Fatal(err)
	}
	seat := seatRefN("8")
	if state, _ := a.ApplyPlatformOrder(ctx, grantOrder(seatRefN("d1"), seat, 2, 2, "1", now+30*86400)); state != "applied" {
		t.Fatal(state)
	}
	cancel := PlatformOrder{OrderRef: seatRefN("d2"), Kind: "cancel_renewal", SeatRef: seat, OfferID: 2, PlanID: 2, Seats: 1, Period: "month",
		BuyerRef: "1", PriceMinor: 2250, Currency: "USD", PeriodEnd: now + 30*86400}
	if state, _ := a.ApplyPlatformOrder(ctx, cancel); state != "applied" {
		t.Fatalf("cancel_renewal %q", state)
	}
	sub, _ := a.Store.Row(ctx, "SELECT state,cancel_at_period_end FROM payment_subscriptions WHERE id=?", seat)
	if pyStr(sub["state"]) != "active" || pyStr(sub["cancel_at_period_end"]) != "1" {
		t.Fatalf("after cancel %v", sub)
	}
	if userExpiry(t, a, 1) != now+30*86400 {
		t.Fatal("cancel_renewal changed the paid period")
	}
	revoke := cancel
	revoke.OrderRef, revoke.Kind = seatRefN("d3"), "revoke"
	for i := 0; i < 2; i++ {
		if state, err := a.ApplyPlatformOrder(ctx, revoke); err != nil || state != "revoked" {
			t.Fatalf("revoke %d: %q %v", i, state, err)
		}
	}
	if got := userExpiry(t, a, 1); got != now {
		t.Fatalf("access not ended: %d, want %d", got, now)
	}
	sub, _ = a.Store.Row(ctx, "SELECT state FROM payment_subscriptions WHERE id=?", seat)
	if pyStr(sub["state"]) != "revoked" {
		t.Fatalf("seat %v", sub)
	}
	// A later grant of a revoked seat is refused.
	if state, _ := a.ApplyPlatformOrder(ctx, grantOrder(seatRefN("d4"), seat, 2, 2, "1", now+60*86400)); state != "rejected" || userExpiry(t, a, 1) != now {
		t.Fatalf("grant after revoke %q", state)
	}
	// A revoke of a seat whose grant was only paid_review leaves the
	// user's own access alone.
	other := seatRefN("9")
	if _, err := a.Store.DB.Exec("UPDATE users SET expires_at=? WHERE id=1", now+5*86400); err != nil {
		t.Fatal(err)
	}
	a.ApplyPlatformOrder(ctx, grantOrder(seatRefN("e1"), other, 1, 1, "1", now+30*86400))
	rv := revoke
	rv.OrderRef, rv.SeatRef = seatRefN("e2"), other
	if state, _ := a.ApplyPlatformOrder(ctx, rv); state != "revoked" || userExpiry(t, a, 1) != now+5*86400 {
		t.Fatalf("paid_review revoke: %q %d", state, userExpiry(t, a, 1))
	}
}

func TestPlatformCancelAutoRenewButton(t *testing.T) {
	a := platformApp(t)
	ctx := context.Background()
	now := a.nowUnix()
	seat := seatRefN("4")
	if state, _ := a.ApplyPlatformOrder(ctx, grantOrder(seatRefN("f1"), seat, 2, 2, "1", now+30*86400)); state != "applied" {
		t.Fatal(state)
	}
	c := userCookie(t, a, 1)
	page := serve(a, "GET", "/portal/billing", c, &http.Cookie{Name: "lang", Value: "zh"}).Body.String()
	if !strings.Contains(page, `value="`+seat+`"`) || !strings.Contains(page, "取消自动续费") {
		t.Fatalf("zh button missing")
	}
	en := serve(a, "GET", "/portal/billing", c, &http.Cookie{Name: "lang", Value: "en"}).Body.String()
	if !strings.Contains(en, "Cancel auto-renew") {
		t.Fatal("en button missing")
	}
	// Another user's seat: refused, nothing written.
	if _, err := a.Store.DB.Exec("INSERT INTO users(id,username,email,status,plan_id,expires_at,password_hash,created_at) VALUES(2,'bob','bob@example.invalid','active',2,9999999999,'MOCK_HASH_654321',1)"); err != nil {
		t.Fatal(err)
	}
	rec := postForm(a, "/portal/billing/cancel", url.Values{"csrf": {"c"}, "subscription_id": {seat}}, userCookie(t, a, 2))
	if rec.Code != 303 {
		t.Fatalf("foreign: %d", rec.Code)
	}
	if _, err := os.Stat(filepath.Join(a.PlatformOrdersDir, seat+platformCancelSuffix)); !os.IsNotExist(err) {
		t.Fatal("foreign cancel written")
	}
	rec = postForm(a, "/portal/billing/cancel", url.Values{"csrf": {"c"}, "subscription_id": {seat}}, c)
	if rec.Code != 303 || rec.Header().Get("Location") != "/portal/billing" {
		t.Fatalf("cancel: %d", rec.Code)
	}
	var req platformCancel
	if err := readSmallStrict(filepath.Join(a.PlatformOrdersDir, seat+platformCancelSuffix), &req); err != nil || req.SeatRef != seat || req.BuyerRef != "1" {
		t.Fatalf("request file %+v %v", req, err)
	}
	sub, _ := a.Store.Row(ctx, "SELECT cancel_at_period_end FROM payment_subscriptions WHERE id=?", seat)
	if pyStr(sub["cancel_at_period_end"]) != "1" {
		t.Fatal("flag not set")
	}
	page = serve(a, "GET", "/portal/billing", c, &http.Cookie{Name: "lang", Value: "en"}).Body.String()
	if strings.Contains(page, "Cancel auto-renew") || !strings.Contains(page, "Renewal canceled for period end") {
		t.Fatal("button still shown after cancel")
	}
}

func TestPlatformOrderFilesAtLeastOnce(t *testing.T) {
	a := platformApp(t)
	ctx := context.Background()
	now := a.nowUnix()
	if _, err := a.Store.DB.Exec("UPDATE users SET expires_at=? WHERE id=1", now+86400); err != nil {
		t.Fatal(err)
	}
	ref := seatRefN("12")
	raw, _ := json.Marshal(grantOrder(ref, seatRefN("3"), 2, 2, "1", now+30*86400))
	write := func() {
		if err := os.WriteFile(filepath.Join(a.PlatformOrdersDir, ref+platformOrderSuffix), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write()
	badRef := seatRefN("34")
	_ = os.WriteFile(filepath.Join(a.PlatformOrdersDir, badRef+platformOrderSuffix), []byte(`{"order_ref":"`+badRef+`","extra":1}`), 0o600)
	if n, err := a.ApplyPlatformOrders(ctx); err != nil || n != 2 {
		t.Fatalf("pass: %d %v", n, err)
	}
	read := func(r string) platformDone {
		var d platformDone
		if err := readSmallStrict(filepath.Join(a.PlatformOrdersDir, r+platformDoneSuffix), &d); err != nil {
			t.Fatal(err)
		}
		return d
	}
	if d := read(ref); d.State != "applied" {
		t.Fatalf("done %+v", d)
	}
	if d := read(badRef); d.State != "rejected" {
		t.Fatalf("bad %+v", d)
	}
	if n, _ := a.ApplyPlatformOrders(ctx); n != 0 {
		t.Fatalf("second pass %d", n)
	}
	_ = os.Remove(filepath.Join(a.PlatformOrdersDir, ref+platformDoneSuffix))
	write()
	if n, _ := a.ApplyPlatformOrders(ctx); n != 1 || read(ref).State != "duplicate" {
		t.Fatal("redelivered file not duplicate")
	}
	if got := userExpiry(t, a, 1); got != now+30*86400+RenewalWaitSeconds {
		t.Fatalf("expiry %d", got)
	}
}
