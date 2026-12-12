package instanceweb

import (
	"context"
	"errors"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// A fresh database in schema mode verify: the main-site plan sync cannot
// create market_plans at request time (the pilot bug, 2026-11-11); the
// start-up bootstrap creates the node tables, after which the sync applies.
func TestNodeTablesBootstrapFreshVerifyDB(t *testing.T) {
	a := fullyInitializedApp(t, SchemaVerify)
	ctx := context.Background()
	a.PlatformOrdersDir = t.TempDir()
	t.Setenv("PLATFORM_MODPROXY_PRICES", filepath.Join(t.TempDir(), "modproxy-prices.json"))
	if row, _ := a.Store.Row(ctx, "SELECT name FROM sqlite_master WHERE name='market_plans'"); row != nil {
		t.Fatal("fresh DB already has market_plans")
	}
	plans := `{"ref":"np_00000000000000b1","plan_id":0,"name":"Claude 席位","ai_category":"Claude","seats":1,"price_minor":4947,"currency":"USD","period":"month","enabled":true,"limits":{}}`
	writeNodeDoc(t, a, nodeDoc(1, plans))
	_, err := a.ApplyNodeConfig(ctx)
	var ge ErrSchemaGuard
	if !errors.As(err, &ge) {
		t.Fatalf("before bootstrap: %v, want the verify-mode refusal", err)
	}
	created, err := EnsureNodeTables(ctx, a.Settings.DBPath())
	if err != nil || strings.Join(created, ",") != "market_plans,market_seats,market_nonces,market_accounts,market_seat_life" {
		t.Fatalf("bootstrap: %v %v", created, err)
	}
	if again, err := EnsureNodeTables(ctx, a.Settings.DBPath()); err != nil || len(again) != 0 {
		t.Fatalf("second bootstrap: %v %v", again, err)
	}
	if applied, err := a.ApplyNodeConfig(ctx); err != nil || !applied {
		t.Fatalf("after bootstrap: %v %v", applied, err)
	}
	if mp, _ := a.Store.Row(ctx, "SELECT plan_id FROM market_plans WHERE ref='np_00000000000000b1'"); mp == nil {
		t.Fatal("plan not applied")
	}
	// Main-site seats work too (market_seats / market_nonces).
	if err := marketTables(ctx, a.Store.DB); err != nil {
		t.Fatalf("market tables in verify mode: %v", err)
	}
	if err := a.Store.VerifySchema(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestNodeTablesBootstrapNeverCreatesDB(t *testing.T) {
	if _, err := EnsureNodeTables(context.Background(), filepath.Join(t.TempDir(), "missing.db")); err == nil {
		t.Fatal("created a database")
	}
}

// A plan deleted on the main site disappears from the document: the node
// removes it (plan and offer) when nobody uses it, and only switches its
// offer off while a user still has it.
func TestNodeConfigDeletedPlans(t *testing.T) {
	a := nodeApp(t)
	ctx := context.Background()
	plans := `{"ref":"np_00000000000000c1","plan_id":0,"name":"甲","ai_category":"Claude","seats":1,"price_minor":1000,"currency":"USD","period":"month","enabled":false,"limits":{}},` +
		`{"ref":"np_00000000000000c2","plan_id":0,"name":"乙","ai_category":"Claude","seats":1,"price_minor":2000,"currency":"USD","period":"month","enabled":true,"limits":{}},` +
		`{"ref":"np_00000000000000c3","plan_id":0,"name":"丙","ai_category":"Claude","seats":1,"price_minor":3000,"currency":"USD","period":"month","enabled":true,"limits":{}}`
	writeNodeDoc(t, a, nodeDoc(1, plans))
	if applied, err := a.ApplyNodeConfig(ctx); err != nil || !applied {
		t.Fatalf("apply: %v %v", applied, err)
	}
	id := func(name string) int64 {
		row, _ := a.Store.Row(ctx, "SELECT id FROM plans WHERE name=?", name)
		v, _ := toInt64(row["id"])
		return v
	}
	jia, bing := id("甲"), id("丙")
	if jia == 0 || bing == 0 {
		t.Fatal("plans not created")
	}
	if _, err := a.Store.DB.ExecContext(ctx, "UPDATE users SET plan_id=? WHERE id=(SELECT MIN(id) FROM users)", bing); err != nil {
		t.Fatal(err)
	}
	// 甲 and 丙 deleted on the main site; 乙 stays.
	keep := `{"ref":"np_00000000000000c2","plan_id":0,"name":"乙","ai_category":"Claude","seats":1,"price_minor":2000,"currency":"USD","period":"month","enabled":true,"limits":{}}`
	writeNodeDoc(t, a, nodeDoc(2, keep))
	if applied, err := a.ApplyNodeConfig(ctx); err != nil || !applied {
		t.Fatalf("apply 2: %v %v", applied, err)
	}
	if row, _ := a.Store.Row(ctx, "SELECT id FROM plans WHERE id=?", jia); row != nil {
		t.Fatal("unused deleted plan kept")
	}
	if row, _ := a.Store.Row(ctx, "SELECT id FROM payment_offers WHERE plan_id=?", jia); row != nil {
		t.Fatal("unused deleted plan's offer kept")
	}
	if row, _ := a.Store.Row(ctx, "SELECT id FROM plans WHERE id=?", bing); row == nil {
		t.Fatal("plan in use removed")
	}
	if row, _ := a.Store.Row(ctx, "SELECT id FROM payment_offers WHERE plan_id=? AND enabled=1", bing); row != nil {
		t.Fatal("plan in use still sold")
	}
	if n, _ := a.Store.Row(ctx, "SELECT COUNT(*) AS n FROM market_plans"); n["n"].(int64) != 1 {
		t.Fatalf("market_plans: %v", n)
	}
	if id("乙") == 0 {
		t.Fatal("listed plan removed")
	}
}

// The public snapshot carries the seat report: active users and, per
// main-site plan, the users who bought on the node itself.
func TestPublicOffersSeatReport(t *testing.T) {
	a := nodeApp(t)
	ctx := context.Background()
	plans := `{"ref":"np_00000000000000d1","plan_id":0,"name":"丁","ai_category":"Claude","seats":1,"price_minor":1000,"currency":"USD","period":"month","enabled":true,"limits":{}}`
	writeNodeDoc(t, a, nodeDoc(1, plans))
	if _, err := a.ApplyNodeConfig(ctx); err != nil {
		t.Fatal(err)
	}
	row, _ := a.Store.Row(ctx, "SELECT id FROM plans WHERE name='丁'")
	pid, _ := toInt64(row["id"])
	if _, err := a.Store.DB.ExecContext(ctx, "UPDATE users SET plan_id=?,status='active' WHERE id=(SELECT MIN(id) FROM users)", pid); err != nil {
		t.Fatal(err)
	}
	snap, err := a.PublicOffersSnapshot(ctx)
	if err != nil || snap.Seats == nil {
		t.Fatalf("snapshot: %+v %v", snap, err)
	}
	used := a.seatsUsed(ctx)
	if snap.Seats.Used != used || snap.Seats.Plans[strconv.FormatInt(pid, 10)] != 1 {
		t.Fatalf("seats: %+v (used %d)", snap.Seats, used)
	}
}

// The seat cap arrives in the node document (max_seats) and is kept in
// market_plans; an older market_plans table gets the column at start.
func TestNodeConfigMaxSeats(t *testing.T) {
	a := nodeApp(t)
	ctx := context.Background()
	if _, err := a.Store.DB.ExecContext(ctx, `CREATE TABLE market_plans(ref TEXT PRIMARY KEY, plan_id INTEGER NOT NULL, seats INTEGER NOT NULL, ai_category TEXT NOT NULL DEFAULT '', limits TEXT NOT NULL DEFAULT '', updated_at INTEGER NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	if _, err := EnsureNodeTables(ctx, a.Settings.DBPath()); err != nil {
		t.Fatal(err)
	}
	plans := `{"ref":"np_00000000000000e1","plan_id":0,"name":"Claude 席位","ai_category":"Claude","seats":1,"price_minor":4947,"currency":"USD","period":"month","enabled":true,"limits":{},"max_seats":3}`
	writeNodeDoc(t, a, nodeDoc(1, plans))
	if applied, err := a.ApplyNodeConfig(ctx); err != nil || !applied {
		t.Fatalf("apply: %v %v", applied, err)
	}
	row, _ := a.Store.Row(ctx, "SELECT max_seats FROM market_plans WHERE ref='np_00000000000000e1'")
	if v, _ := toInt64(row["max_seats"]); v != 3 {
		t.Fatalf("max_seats: %v", row)
	}
	writeNodeDoc(t, a, nodeDoc(2, strings.Replace(plans, `"max_seats":3`, `"max_seats":-1`, 1)))
	if _, err := a.ApplyNodeConfig(ctx); err == nil {
		t.Fatal("negative cap accepted")
	}
}
