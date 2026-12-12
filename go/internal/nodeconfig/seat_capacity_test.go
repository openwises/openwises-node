package nodeconfig

import (
	"context"
	"testing"
)

// Batch 4: 可售 = limit − in use − pending gift. An accepted gift is a
// manual seat (already in use, never subtracted twice); a revoked or
// declined gift subtracts nothing.
func TestNodeSeatCapacityGifts(t *testing.T) {
	s := testService(t)
	ctx := context.Background()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := s.DB.Exec(q, args...); err != nil {
			t.Fatalf("%v: %s", err, q)
		}
	}
	for _, q := range []string{
		`CREATE TABLE seat_orders(order_ref TEXT PRIMARY KEY,instance_id TEXT,offer_id INTEGER,plan_id INTEGER,seats INTEGER,status TEXT NOT NULL DEFAULT 'paid',buyer_ref TEXT NOT NULL DEFAULT '',created INTEGER NOT NULL DEFAULT 0)`,
		`CREATE TABLE seat_subscriptions(seat_ref TEXT PRIMARY KEY,instance_id TEXT,owner_uid TEXT NOT NULL DEFAULT '',buyer_ref TEXT NOT NULL DEFAULT '',status TEXT,period_end INTEGER,revoked_at INTEGER)`,
		`CREATE TABLE instance_seat_reports(instance_id TEXT PRIMARY KEY,seats TEXT,reported_at INTEGER)`,
		`CREATE TABLE accounts(id TEXT PRIMARY KEY,email TEXT)`,
		`CREATE TABLE seat_manual(seat_ref TEXT PRIMARY KEY,customer_id TEXT,instance_id TEXT,granted INTEGER)`,
		`CREATE TABLE market_buyers(customer_id TEXT,instance_id TEXT,buyer_ref TEXT,created INTEGER)`,
		`CREATE TABLE IF NOT EXISTS instance_registrations(instance_id TEXT PRIMARY KEY,owner_id TEXT)`,
		`CREATE TABLE IF NOT EXISTS node_claude_limit_override(instance_id TEXT PRIMARY KEY,seat_limit INTEGER,note TEXT,actor TEXT,created INTEGER)`,
	} {
		exec(q)
	}
	exec(`INSERT INTO instance_registrations VALUES('inst-g','owner')`)
	exec(`INSERT INTO accounts VALUES('owner','o@example.org'),('buyer','b@example.net'),('friend','f@example.net')`)
	exec(`INSERT INTO instance_seat_reports VALUES('inst-g','{"used":0,"cap":4,"claude_max":1}',?)`, testNow)
	end := testNow + 86400
	exec(`INSERT INTO seat_orders(order_ref,instance_id,offer_id,plan_id,seats,buyer_ref) VALUES('s-paid','inst-g',1,5,1,'cb_b')`)
	exec(`INSERT INTO seat_subscriptions VALUES('s-paid','inst-g','owner','cb_b','active',?,0)`, end)
	exec(`INSERT INTO market_buyers VALUES('buyer','inst-g','cb_b',1)`)
	want := func(name string, limit, used, reserved, avail int64) {
		t.Helper()
		c, err := NodeSeatCapacity(ctx, s.DB, "inst-g", testNow)
		if err != nil || !c.Known || c.Limit != limit || c.Used != used || c.Reserved != reserved || c.Available != avail {
			t.Fatalf("%s: %+v %v, want limit %d used %d reserved %d available %d", name, c, err, limit, used, reserved, avail)
		}
	}
	// No seat_gifts table at all (older store) and no gift.
	want("no table", 6, 1, 0, 5)
	exec(`CREATE TABLE seat_gifts(id TEXT PRIMARY KEY,instance_id TEXT NOT NULL,owner_id TEXT NOT NULL,recipient_id TEXT NOT NULL,offer_id INTEGER,days INTEGER,status TEXT,seat_ref TEXT,created INTEGER,updated INTEGER)`)
	want("no gift", 6, 1, 0, 5)
	exec(`INSERT INTO seat_gifts VALUES('g1','inst-g','owner','friend',1,30,'pending','',1,1)`)
	want("pending", 6, 1, 1, 4)
	if c, _ := NodeSeatCapacity(ctx, s.DB, "inst-g", testNow); c.Gifts != 1 {
		t.Fatalf("gift badge count %d", c.Gifts)
	}
	// Accepted: provisioned as a manual seat for the recipient.
	exec(`UPDATE seat_gifts SET status='active',seat_ref='s-gift' WHERE id='g1'`)
	exec(`INSERT INTO seat_orders(order_ref,instance_id,offer_id,plan_id,seats,buyer_ref) VALUES('s-gift','inst-g',1,5,1,'')`)
	exec(`INSERT INTO seat_subscriptions VALUES('s-gift','inst-g','owner','','active',?,0)`, end)
	exec(`INSERT INTO seat_manual VALUES('s-gift','friend','inst-g',1)`)
	want("accepted", 6, 2, 0, 4)
	// Revoked: the seat is revoked and the gift holds nothing.
	exec(`UPDATE seat_gifts SET status='revoked' WHERE id='g1'`)
	exec(`UPDATE seat_subscriptions SET revoked_at=?,status='revoked' WHERE seat_ref='s-gift'`, testNow-60)
	want("revoked", 6, 1, 0, 5)
	exec(`INSERT INTO seat_gifts VALUES('g2','inst-g','owner','friend',1,7,'declined','',2,2)`)
	want("declined", 6, 1, 0, 5)
	// Ultra counts 8, an override wins, the floor is 0.
	exec(`UPDATE instance_seat_reports SET seats='{"used":0,"cap":8,"claude_max":1,"claude_ultra":1}'`)
	want("ultra", 8, 1, 0, 7)
	exec(`INSERT INTO node_claude_limit_override VALUES('inst-g',1,'n','a',1)`)
	exec(`INSERT INTO seat_gifts VALUES('g3','inst-g','owner','friend',1,7,'pending','',3,3)`)
	want("override floor", 1, 1, 1, 0)
}
