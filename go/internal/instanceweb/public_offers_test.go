package instanceweb

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// publicOffersApp: the pilot's three plans plus plans that must never
// be reported (no seat count, unsupported period, disabled offer) and a
// user with an e-mail address and an order (user data must not leak).
func publicOffersApp(t *testing.T) *App {
	t.Helper()
	g := loadGoldenFile(t, "golden_usr.json")
	a, _ := goldenApp(t, g, "usr_plain")
	ctx := context.Background()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := a.Store.DB.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	for _, table := range []string{"payment_subscriptions", "payment_receipts", "payment_orders", "payment_offers",
		"hook_jobs", "ide_access", "gateway_keys", "invites", "usage_snapshots", "user_profiles", "users", "plans"} {
		exec("DELETE FROM " + table)
	}
	for _, p := range []struct {
		id   int64
		name string
		days int64
	}{{1, "3 Seats", 30}, {2, "1 Seat", 30}, {3, "2 Seats", 30}, {4, "Enterprise", 30}, {5, "1 Seat yearly", 365}, {6, "1 Seat weekly", 7}} {
		exec("INSERT INTO plans(id,name,duration_days,models,created_at) VALUES(?,?,?,'',1)", p.id, p.name, p.days)
	}
	offer := func(id, plan, amount int64, kind, interval string, enabled int) {
		exec("INSERT INTO payment_offers(id,plan_id,amount,currency,kind,interval,enabled,updated_at) VALUES(?,?,?,'usd',?,?,?,1)",
			id, plan, amount, kind, interval, enabled)
	}
	offer(1, 1, 6750, "subscription", "month", 1)
	offer(2, 2, 2250, "subscription", "month", 1)
	offer(3, 3, 4500, "subscription", "month", 1)
	offer(4, 4, 9900, "subscription", "month", 1) // no seat count in the name
	offer(5, 5, 22000, "once", "", 1)             // one-time, 365 days = year
	offer(6, 6, 700, "once", "", 1)               // 7 days: no month/year
	offer(7, 2, 20000, "subscription", "year", 0) // disabled
	exec("INSERT INTO users(id,username,email,status,plan_id,expires_at,password_hash,created_at) VALUES(1,'alice','alice@example.invalid','active',2,9999999999,'MOCK_HASH_123456',1)")
	exec("INSERT INTO payment_orders(id,user_id,offer_id,plan_id,plan_name,days,amount,currency,kind,interval,provider,provider_ref,state,created_at,updated_at) VALUES('o1',1,2,2,'1 Seat',30,2250,'usd','subscription','month','stripe','cs_secret_ref','applied',1,1)")
	return a
}

func setPlanVisibility(t *testing.T, a *App, mode string) {
	t.Helper()
	if err := a.Store.KVSet(context.Background(), "pay_plan_visibility", mode, a.nowUnix()); err != nil {
		t.Fatal(err)
	}
}

func TestPublicOffersEntrance(t *testing.T) {
	a := publicOffersApp(t)
	setPlanVisibility(t, a, "entrance")
	snap, err := a.PublicOffersSnapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if snap.SchemaVersion != 1 || snap.Visibility != "entrance" {
		t.Fatalf("%+v", snap)
	}
	var got []string
	for _, o := range snap.Offers {
		got = append(got, o.Name)
	}
	// Landing order (seats, then price); no seat count, weekly and
	// disabled offers are left out.
	if want := "1 Seat|1 Seat yearly|2 Seats|3 Seats"; strings.Join(got, "|") != want {
		t.Fatalf("offers %v, want %s", got, want)
	}
	o := snap.Offers[0]
	if o.ID != 2 || o.PlanID != 2 || o.Seats != 1 || o.PriceMinor != 2250 || o.Currency != "USD" || o.Period != "month" || !o.Enabled {
		t.Fatalf("1 Seat = %+v", o)
	}
	if y := snap.Offers[1]; y.Period != "year" || y.PriceMinor != 22000 {
		t.Fatalf("yearly = %+v", y)
	}
}

// Privacy: in after_login mode nothing is sent (an empty set, which
// clears the centre); in any mode the document carries only the plan
// fields, never user, order or payment data.
func TestPublicOffersPrivacy(t *testing.T) {
	a := publicOffersApp(t)
	ctx := context.Background()
	for _, mode := range []string{"", "after_login", "bogus"} {
		if mode != "" {
			setPlanVisibility(t, a, mode)
		}
		snap, err := a.PublicOffersSnapshot(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if snap.Visibility != "after_login" || len(snap.Offers) != 0 {
			t.Fatalf("mode %q: %+v", mode, snap)
		}
		raw, _ := json.Marshal(snap)
		if string(raw) != `{"schema_version":1,"visibility":"after_login","offers":[]}` {
			t.Fatalf("mode %q: %s", mode, raw)
		}
	}
	setPlanVisibility(t, a, "entrance")
	snap, _ := a.PublicOffersSnapshot(ctx)
	raw, _ := json.Marshal(snap)
	for _, leak := range []string{"alice", "@", "MOCK_HASH", "cs_secret_ref", "o1", "username", "email", "user", "order"} {
		if strings.Contains(string(raw), leak) {
			t.Errorf("snapshot leaks %q: %s", leak, raw)
		}
	}
	// Exactly the centre's offer keys (instanceoffers.Parse refuses any
	// other key set).
	var doc struct {
		Offers []map[string]any `json:"offers"`
	}
	_ = json.Unmarshal(raw, &doc)
	for _, o := range doc.Offers {
		var keys []string
		for k := range o {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		if want := "ai_category currency enabled id name name_en name_zh period plan_id price_minor seats"; strings.Join(keys, " ") != want {
			t.Fatalf("offer keys %v", keys)
		}
	}
}

func TestWritePublicOffers(t *testing.T) {
	a := publicOffersApp(t)
	ctx := context.Background()
	if err := a.WritePublicOffers(ctx); err != nil {
		t.Fatal("no path must be a no-op:", err)
	}
	a.PublicOffersPath = filepath.Join(t.TempDir(), "public-offers.json")
	if err := a.WritePublicOffers(ctx); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(a.PublicOffersPath)
	if err != nil || string(raw) != "{\"schema_version\":1,\"visibility\":\"after_login\",\"offers\":[]}\n" {
		t.Fatalf("%q %v", raw, err)
	}
	if st, _ := os.Stat(a.PublicOffersPath); st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", st.Mode())
	}
	// An admin switching the display to the entrance rewrites it.
	setPlanVisibility(t, a, "entrance")
	a.publicOffersChanged(ctx)
	raw, _ = os.ReadFile(a.PublicOffersPath)
	var doc PublicOffers
	if err := json.Unmarshal(raw, &doc); err != nil || len(doc.Offers) != 4 || doc.Visibility != "entrance" {
		t.Fatalf("%s %v", raw, err)
	}
	// Unchanged content: the file is not rewritten (same inode/mtime).
	before, _ := os.Stat(a.PublicOffersPath)
	if err := a.WritePublicOffers(ctx); err != nil {
		t.Fatal(err)
	}
	after, _ := os.Stat(a.PublicOffersPath)
	if !os.SameFile(before, after) || !before.ModTime().Equal(after.ModTime()) {
		t.Fatal("unchanged snapshot rewritten")
	}
	entries, _ := os.ReadDir(filepath.Dir(a.PublicOffersPath))
	if len(entries) != 1 {
		t.Fatalf("temp files left: %v", entries)
	}
}

func TestPublicOfferTextLimits(t *testing.T) {
	long := strings.Repeat("长", 200)
	p, ok := publicOffer(map[string]any{"id": int64(1), "plan_id": int64(1), "amount": int64(100), "currency": "eur",
		"kind": "subscription", "interval": "month", "enabled": int64(1), "name": "\x01 1 Seat " + long,
		"name_zh": nil, "name_en": "  ", "ai_category_en": nil, "ai_category_zh": " Claude "})
	if !ok || len([]rune(p.Name)) > publicNameRunes || strings.HasPrefix(p.Name, " ") || p.NameZh != "" || p.NameEn != "" ||
		p.AICategory != "Claude" || p.Currency != "EUR" {
		t.Fatalf("%+v %v", p, ok)
	}
	for name, o := range map[string]map[string]any{
		"negative": {"id": int64(1), "plan_id": int64(1), "amount": int64(-5), "currency": "usd", "kind": "subscription", "interval": "month", "enabled": int64(1), "name": "1 Seat"},
		"currency": {"id": int64(1), "plan_id": int64(1), "amount": int64(5), "currency": "us$", "kind": "subscription", "interval": "month", "enabled": int64(1), "name": "1 Seat"},
		"disabled": {"id": int64(1), "plan_id": int64(1), "amount": int64(5), "currency": "usd", "kind": "subscription", "interval": "month", "enabled": int64(0), "name": "1 Seat"},
	} {
		if _, ok := publicOffer(o); ok {
			t.Errorf("%s accepted", name)
		}
	}
}
