package nodeconfig

import (
	"context"
	"testing"
)

// 2026-11-28 (Hanoi #3 showed 「已用 5 / 共 4」): the owner's own seats and
// test-account seats take no capacity and are never counted publicly;
// paid and manual seats of real buyers are (an admin-assigned manual seat
// to a real user counts). A revoked manual seat never counts.
func TestCapacityExcludesOwnerAndTestSeats(t *testing.T) {
	s := testService(t)
	ctx := context.Background()
	for _, q := range []string{
		`CREATE TABLE seat_orders(order_ref TEXT PRIMARY KEY,instance_id TEXT,offer_id INTEGER,plan_id INTEGER,seats INTEGER,status TEXT NOT NULL DEFAULT 'paid',buyer_ref TEXT NOT NULL DEFAULT '',created INTEGER NOT NULL DEFAULT 0)`,
		`CREATE TABLE seat_subscriptions(seat_ref TEXT PRIMARY KEY,instance_id TEXT,owner_uid TEXT NOT NULL DEFAULT '',buyer_ref TEXT NOT NULL DEFAULT '',status TEXT,period_end INTEGER,revoked_at INTEGER)`,
		`CREATE TABLE instance_seat_reports(instance_id TEXT PRIMARY KEY,seats TEXT,reported_at INTEGER)`,
		`CREATE TABLE accounts(id TEXT PRIMARY KEY,email TEXT)`,
		`CREATE TABLE seat_manual(seat_ref TEXT PRIMARY KEY,customer_id TEXT,instance_id TEXT,granted INTEGER)`,
		`CREATE TABLE market_buyers(customer_id TEXT,instance_id TEXT,buyer_ref TEXT,created INTEGER)`,
		`CREATE TABLE IF NOT EXISTS instance_registrations(instance_id TEXT PRIMARY KEY,owner_id TEXT)`,
	} {
		if _, err := s.DB.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := s.DB.Exec(q, args...); err != nil {
			t.Fatalf("%v: %s", err, q)
		}
	}
	exec(`INSERT INTO instance_registrations(instance_id,owner_id) VALUES('inst-h','owner')`)
	for _, a := range [][2]string{{"owner", "hello@example.org"}, {"real", "59163066@qq.example"}, {"buyer", "buyer@example.net"}, {"tester", "smoke-0a1b2c3d@example.com"}, {"e2e", "e2e-ci@example.com"}} {
		exec(`INSERT INTO accounts VALUES(?,?)`, a[0], a[1])
	}
	end := testNow + 86400
	seat := func(ref, buyerRef, manualFor string, revoked int64) {
		t.Helper()
		exec(`INSERT INTO seat_orders(order_ref,instance_id,offer_id,plan_id,seats,buyer_ref) VALUES(?,'inst-h',1,5,1,?)`, ref, buyerRef)
		exec(`INSERT INTO seat_subscriptions(seat_ref,instance_id,owner_uid,buyer_ref,status,period_end,revoked_at) VALUES(?,'inst-h','owner',?,'active',?,?)`, ref, buyerRef, end, revoked)
		if manualFor != "" {
			exec(`INSERT INTO seat_manual VALUES(?,?,'inst-h',1)`, ref, manualFor)
		}
	}
	exec(`INSERT INTO market_buyers VALUES('owner','inst-h','cb_owner',1),('buyer','inst-h','cb_buyer',1)`)
	seat("s-owner-manual", "cb_owner", "owner", 0) // the owner's own manual seat
	seat("s-owner-paid", "cb_owner", "", 0)        // the owner paid on his own node
	seat("s-test", "cb_t", "tester", 0)            // CI / e2e test seat
	seat("s-e2e", "cb_e", "e2e", 0)                // e2e account seat
	seat("s-real-manual", "cb_r", "real", 0)       // admin-assigned to a real user: counts
	seat("s-real-paid", "cb_buyer", "", 0)         // a paying buyer: counts
	seat("s-revoked", "cb_r2", "real", testNow-60) // revoked manual seat: never counts
	if n, err := PlatformSold(ctx, s.DB, "inst-h", 5, testNow); err != nil || n != 2 {
		t.Fatalf("sold %d %v, want 2 (real manual + real paid)", n, err)
	}
	exec(`INSERT INTO instance_seat_reports VALUES('inst-h','{"used":9,"cap":9,"plans":{"5":1},"claude_max":1}',?)`, testNow)
	if n, err := CapacityUsed(ctx, s.DB, "inst-h", testNow); err != nil || n != 3 {
		t.Fatalf("used %d %v, want 3 (2 platform + 1 node-local plan buyer; never the node's raw 9)", n, err)
	}
	// The current registration owner is excluded too (a transferred node).
	exec(`UPDATE instance_registrations SET owner_id='buyer' WHERE instance_id='inst-h'`)
	if n, _ := PlatformSold(ctx, s.DB, "inst-h", 5, testNow); n != 1 {
		t.Fatalf("after owner change sold %d, want 1", n)
	}
}
