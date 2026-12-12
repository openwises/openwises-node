package instanceweb

// Central marketplace phase 1, node side: a main-site delivery
// provisions the seat's own user and key, renewals / cancel / revoke
// reuse the #39 paths, and the centre-signed key link shows or rotates
// the key once. Synthetic stores and a fake gateway only.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"openwises/platform/internal/legacybrand"
)

type marketGateway struct {
	usrUnwiredGateway
	n       int
	keys    map[string]string // key id -> secret
	removed []string
}

func (g *marketGateway) FindKey(context.Context, string) (*usrKeyRow, error) { return nil, nil }
func (g *marketGateway) NewSecret(context.Context) (string, error) {
	g.n++
	return fmt.Sprintf("sk-market-test-%04d", g.n), nil
}
func (g *marketGateway) AddKey(ctx context.Context, name, secret string) (string, string, error) {
	if secret == "" {
		secret, _ = g.NewSecret(ctx)
	}
	id := fmt.Sprintf("kid-%d", len(g.keys)+len(g.removed)+1)
	g.keys[id] = secret
	return id, secret, nil
}
func (g *marketGateway) RemoveKey(_ context.Context, id string) error {
	delete(g.keys, id)
	g.removed = append(g.removed, id)
	return nil
}
func (g *marketGateway) SetLimits(context.Context, string, [][]string) error { return nil }
func (g *marketGateway) SetModels(context.Context, string, []string) error   { return nil }

const (
	marketBuyer  = "cb_00112233445566778899aabb"
	marketSecret = "5ec2e75ec2e75ec2e75ec2e75ec2e75ec2e75ec2e75ec2e75ec2e75ec2e75ec2"
)

func marketApp(t *testing.T) (*App, *marketGateway) {
	t.Helper()
	a := platformApp(t)
	t.Cleanup(func() { UsrForget(a) })
	g := &marketGateway{usrUnwiredGateway: usrUnwiredGateway{a}, keys: map[string]string{}}
	UsrSetGateway(a, g)
	a.Settings.SSHEnabled = false
	return a, g
}

func marketGrant(ref, seat string, periodEnd int64) PlatformOrder {
	o := grantOrder(ref, seat, 2, 2, marketBuyer, periodEnd)
	o.Market = &PlatformMarket{Secret: marketSecret}
	return o
}

func marketURL(seat, act string, exp int64, nonce, secret string) string {
	q := url.Values{"seat": {seat}, "act": {act}, "exp": {strconv.FormatInt(exp, 10)}, "n": {nonce}, "sig": {marketSig(secret, seat, act, exp, nonce)}}
	return MarketKeyPath + "?" + q.Encode()
}

func marketPost(a *App, rawURL string, extra url.Values) *httptest.ResponseRecorder {
	u, _ := url.Parse(rawURL)
	form := u.Query()
	for k, v := range extra {
		form[k] = v
	}
	req := httptest.NewRequest("POST", "https://node.example.invalid"+MarketKeyPath, strings.NewReader(form.Encode()))
	req.RemoteAddr = "testclient:50000"
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	a.ServeHTTP(rec, req)
	return rec
}

func marketGet(a *App, rawURL string) *httptest.ResponseRecorder {
	req := httptest.NewRequest("GET", "https://node.example.invalid"+rawURL, nil)
	req.RemoteAddr = "testclient:50000"
	rec := httptest.NewRecorder()
	a.ServeHTTP(rec, req)
	return rec
}

func TestMarketDeliveryProvisionsUser(t *testing.T) {
	a, g := marketApp(t)
	ctx := context.Background()
	now := a.nowUnix()
	seat := seatRefN("7")
	if state, err := a.ApplyPlatformOrder(ctx, marketGrant(seatRefN("b1"), seat, now+30*86400)); err != nil || state != "applied" {
		t.Fatalf("grant: %q %v", state, err)
	}
	u, _ := a.Store.Row(ctx, "SELECT u.id,u.username,u.email,u.status,u.plan_id,u.expires_at FROM users u JOIN market_seats m ON m.user_id=u.id WHERE m.seat_ref=?", seat)
	if u == nil || pyStr(u["username"]) != "mk_"+seat[4:16] || pyStr(u["email"]) != "" || pyStr(u["status"]) != "active" {
		t.Fatalf("user %v", u)
	}
	uid, _ := toInt64(u["id"])
	if pid, _ := toInt64(u["plan_id"]); pid != 2 || userExpiry(t, a, uid) != now+30*86400+RenewalWaitSeconds {
		t.Fatalf("plan %v expiry %d", u["plan_id"], userExpiry(t, a, uid))
	}
	if k, _ := a.Store.Row(ctx, "SELECT key_id FROM gateway_keys WHERE user_id=?", uid); k == nil || len(g.keys) != 1 {
		t.Fatalf("gateway key %v %v", k, g.keys)
	}
	// Redelivery is a duplicate; a renewal extends the same user.
	if state, _ := a.ApplyPlatformOrder(ctx, marketGrant(seatRefN("b1"), seat, now+30*86400)); state != "duplicate" {
		t.Fatalf("redelivery %q", state)
	}
	if state, _ := a.ApplyPlatformOrder(ctx, marketGrant(seatRefN("b2"), seat, now+60*86400)); state != "applied" || userExpiry(t, a, uid) != now+60*86400+RenewalWaitSeconds {
		t.Fatalf("renewal %q %d", state, userExpiry(t, a, uid))
	}
	var users int
	_ = a.Store.DB.QueryRow("SELECT count(*) FROM users WHERE username LIKE 'mk_%'").Scan(&users)
	if users != 1 || len(g.keys) != 1 {
		t.Fatalf("users %d keys %d", users, len(g.keys))
	}
	// Refusals: no secret on a new seat, a numeric buyer with a market
	// part, another pseudonym on a bound seat.
	noSecret := grantOrder(seatRefN("c1"), seatRefN("8"), 2, 2, marketBuyer, now+30*86400)
	numeric := grantOrder(seatRefN("c2"), seatRefN("9"), 2, 2, "1", now+30*86400)
	numeric.Market = &PlatformMarket{Secret: marketSecret}
	other := marketGrant(seatRefN("c3"), seat, now+90*86400)
	other.BuyerRef = "cb_ffffffffffffffffffffffff"
	for name, o := range map[string]PlatformOrder{"no secret": noSecret, "numeric+market": numeric, "other buyer": other} {
		if state, err := a.ApplyPlatformOrder(ctx, o); err != nil || state != "rejected" {
			t.Errorf("%s: %q %v", name, state, err)
		}
	}
	// The existing node-user grant path is unchanged.
	if _, err := a.Store.DB.Exec("UPDATE users SET expires_at=? WHERE id=1", now+86400); err != nil {
		t.Fatal(err)
	}
	if state, _ := a.ApplyPlatformOrder(ctx, grantOrder(seatRefN("d1"), seatRefN("6"), 2, 2, "1", now+30*86400)); state != "applied" {
		t.Fatalf("node user grant %q", state)
	}

	// Cancel auto-renew from the centre, then revoke (refund).
	cancel := marketGrant(seatRefN("e1"), seat, now+60*86400)
	cancel.Kind = "cancel_renewal"
	if state, _ := a.ApplyPlatformOrder(ctx, cancel); state != "applied" {
		t.Fatalf("cancel_renewal %q", state)
	}
	if sub, _ := a.Store.Row(ctx, "SELECT cancel_at_period_end FROM payment_subscriptions WHERE id=?", seat); sub == nil || !truthy(sub["cancel_at_period_end"]) {
		t.Fatalf("cancel flag %v", sub)
	}
	revoke := marketGrant(seatRefN("e2"), seat, 0)
	revoke.Kind = "revoke"
	if state, _ := a.ApplyPlatformOrder(ctx, revoke); state != "revoked" || userExpiry(t, a, uid) > a.nowUnix() {
		t.Fatalf("revoke %q %d", state, userExpiry(t, a, uid))
	}
	link := marketURL(seat, "reveal", a.nowUnix()+300, strings.Repeat("ab", 16), marketSecret)
	if rec := marketPost(a, link, nil); rec.Code != http.StatusConflict || strings.Contains(rec.Body.String(), "sk-market-test") {
		t.Fatalf("reveal after revoke: %d %s", rec.Code, rec.Body.String())
	}
}

func TestMarketKeyLink(t *testing.T) {
	a, g := marketApp(t)
	ctx := context.Background()
	now := a.nowUnix()
	seat := seatRefN("7")
	if state, err := a.ApplyPlatformOrder(ctx, marketGrant(seatRefN("b1"), seat, now+30*86400)); err != nil || state != "applied" {
		t.Fatalf("grant: %q %v", state, err)
	}
	grantAPIAll(t, a)
	var first string
	for _, s := range g.keys {
		first = s
	}
	nonce := strings.Repeat("0a", 16)
	link := marketURL(seat, "reveal", now+300, nonce, marketSecret)
	// GET: one button, no key yet, nothing used up.
	rec := marketGet(a, link)
	if rec.Code != 200 || strings.Contains(rec.Body.String(), first) || strings.Count(chromeNoticeRE.ReplaceAllString(rec.Body.String(), ""), "<button") != 1 ||
		rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("get: %d %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), a.Settings.GatewayPublicURL) {
		t.Fatal("endpoint not shown")
	}
	// POST: the key, once.
	rec = marketPost(a, link, nil)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `<code id="market-key">`+first+`</code>`) {
		t.Fatalf("reveal: %d %s", rec.Code, rec.Body.String())
	}
	if rec = marketPost(a, link, nil); rec.Code != http.StatusForbidden || strings.Contains(rec.Body.String(), first) {
		t.Fatalf("replay: %d", rec.Code)
	}
	if rec = marketGet(a, link); rec.Code != http.StatusForbidden {
		t.Fatalf("used link GET: %d", rec.Code)
	}
	// Bad signature, wrong secret, expired, too far ahead, wrong seat.
	for name, l := range map[string]string{
		"wrong secret": marketURL(seat, "reveal", now+300, strings.Repeat("0b", 16), strings.Repeat("00", 32)),
		"expired":      marketURL(seat, "reveal", now-1, strings.Repeat("0c", 16), marketSecret),
		"too far":      marketURL(seat, "reveal", now+3600, strings.Repeat("0d", 16), marketSecret),
		"unknown seat": marketURL(seatRefN("8"), "reveal", now+300, strings.Repeat("0e", 16), marketSecret),
		"act swapped":  strings.Replace(marketURL(seat, "reveal", now+300, strings.Repeat("0f", 16), marketSecret), "act=reveal", "act=rotate", 1),
	} {
		if rec := marketPost(a, l, nil); rec.Code != http.StatusForbidden || strings.Contains(rec.Body.String(), "sk-market-test") {
			t.Errorf("%s: %d", name, rec.Code)
		}
	}
	// A foreign Origin is refused.
	req := httptest.NewRequest("POST", "https://node.example.invalid"+MarketKeyPath, strings.NewReader(mustQuery(marketURL(seat, "reveal", now+300, strings.Repeat("1a", 16), marketSecret))))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "https://evil.example")
	req.RemoteAddr = "testclient:50000"
	w := httptest.NewRecorder()
	a.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("foreign origin: %d", w.Code)
	}
	// Rotate: a new key, the old one removed from the gateway.
	rec = marketPost(a, marketURL(seat, "rotate", now+300, strings.Repeat("2b", 16), marketSecret), nil)
	if rec.Code != 200 || strings.Contains(rec.Body.String(), first) || !strings.Contains(rec.Body.String(), "sk-market-test-") || len(g.removed) != 1 {
		t.Fatalf("rotate: %d %v %s", rec.Code, g.removed, rec.Body.String())
	}
	// Audit trail names the seat, never the key.
	rows, _ := a.Store.DB.Query("SELECT action,detail FROM audit_log")
	defer rows.Close()
	for rows.Next() {
		var action, detail string
		_ = rows.Scan(&action, &detail)
		if strings.Contains(detail, "sk-market-test") {
			t.Fatalf("key in audit: %s", action)
		}
	}
}

func TestMarketPubkeyRequiredPage(t *testing.T) {
	a, _ := marketApp(t)
	ctx := context.Background()
	now := a.nowUnix()
	seat := seatRefN("7")
	if state, err := a.ApplyPlatformOrder(ctx, marketGrant(seatRefN("b1"), seat, now+30*86400)); err != nil || state != "applied" {
		t.Fatalf("grant: %q %v", state, err)
	}
	a.Settings.SSHEnabled = true
	rec := marketGet(a, marketURL(seat, "reveal", now+300, strings.Repeat("3c", 16), marketSecret))
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `name="pubkey"`) {
		t.Fatalf("pubkey page: %d %s", rec.Code, rec.Body.String())
	}
}

func TestMarketGroupForPlanModels(t *testing.T) {
	for models, want := range map[string]string{"": "all", "claude/*": "claude", "gpt-4o gpt-5": "openai", "gemini-2.5": "gemini", "claude/* gpt-5": "all"} {
		g, ssh := marketGroup(models)
		if g != want || ssh != (want == "all" || want == "claude") {
			t.Errorf("%q: %s %v", models, g, ssh)
		}
	}
}

func TestMarketAnnouncement(t *testing.T) {
	a, _ := marketApp(t)
	path := filepath.Join(a.PlatformOrdersDir, platformMarketName)
	a.Settings.GatewayPublicURL = "https://gw.node.example.invalid/"
	a.Settings.IDEEnabled = true
	if err := a.writeMarketAnnouncement(); err != nil {
		t.Fatal(err)
	}
	raw, err := legacybrand.ReadFixture(path)
	var doc map[string]any
	if err != nil || json.Unmarshal(raw, &doc) != nil || doc["endpoint"] != "https://gw.node.example.invalid" || len(doc) != 2 {
		t.Fatalf("market.json %s %v", raw, err)
	}
	if st, _ := os.Stat(path); st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", st.Mode())
	}
	for _, set := range []func(){
		func() { a.Settings.GatewayPublicURL = "http://127.0.0.1:3425" },
		func() {
			a.Settings.GatewayPublicURL = "https://gw.example.invalid"
			a.PlatformCheckout = PlatformCheckoutOff
		},
	} {
		set()
		if err := a.writeMarketAnnouncement(); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatal("announcement kept")
		}
	}
}

func mustQuery(raw string) string {
	u, _ := url.Parse(raw)
	return u.RawQuery
}
