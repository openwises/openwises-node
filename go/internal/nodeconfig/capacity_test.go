package nodeconfig

import (
	"context"
	"strings"
	"testing"
)

func capacityTables(t *testing.T, s *Service) {
	t.Helper()
	for _, q := range []string{
		`CREATE TABLE seat_orders(order_ref TEXT PRIMARY KEY,instance_id TEXT,offer_id INTEGER,plan_id INTEGER,seats INTEGER,status TEXT NOT NULL DEFAULT 'paid',buyer_ref TEXT NOT NULL DEFAULT '',created INTEGER NOT NULL DEFAULT 0)`,
		`CREATE TABLE seat_subscriptions(seat_ref TEXT PRIMARY KEY,instance_id TEXT,status TEXT,period_end INTEGER,revoked_at INTEGER)`,
		`CREATE TABLE instance_seat_reports(instance_id TEXT PRIMARY KEY,seats TEXT,reported_at INTEGER)`,
	} {
		if _, err := s.DB.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
}

func TestMigrateAddsMaxSeats(t *testing.T) {
	s := testService(t)
	if _, err := s.DB.Exec(`CREATE TABLE np_old AS SELECT * FROM node_plans`); err != nil {
		t.Fatal(err)
	}
	// Old layout: drop and recreate node_plans without the column.
	for _, q := range []string{`DROP TABLE node_plans`, `CREATE TABLE node_plans(ref TEXT PRIMARY KEY,instance_id TEXT,plan_id INTEGER,name TEXT,ai_category TEXT,seats INTEGER,
price_minor INTEGER,currency TEXT,period TEXT,enabled INTEGER,position INTEGER,limits TEXT,created INTEGER,updated INTEGER)`} {
		if _, err := s.DB.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 2; i++ {
		if err := Migrate(s.DB); err != nil {
			t.Fatal(err)
		}
	}
	var n int
	_ = s.DB.QueryRow(`SELECT count(*) FROM pragma_table_info('node_plans') WHERE name='max_seats_total'`).Scan(&n)
	if n != 1 {
		t.Fatal("column not added")
	}
}

func TestOfferAvailability(t *testing.T) {
	s := testService(t)
	capacityTables(t, s)
	ctx := context.Background()
	if err := s.SavePlan("owner", "inst-a", Plan{Name: "Codex 席位", AICategory: "Codex", Seats: 1, PriceMinor: 4947, Currency: "USD", Period: "month", Enabled: true, MaxSeatsTotal: 4}); err != nil {
		t.Fatal(err)
	}
	if err := s.SavePlan("owner", "inst-a", Plan{Name: "x", Seats: 1, PriceMinor: 1, Currency: "USD", Period: "month", MaxSeatsTotal: MaxSeatsTotal + 1}); err != ErrMaxSeats {
		t.Fatalf("too many: %v", err)
	}
	av := func() Availability {
		t.Helper()
		a, err := OfferAvailability(ctx, s.DB, "inst-a", Offer{PlanID: 5, Name: "Codex 席位", Category: "Codex", Seats: 1}, testNow)
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	if a := av(); !a.Limited || a.Remaining != 4 || a.SoldOut(1) {
		t.Fatalf("fresh: %+v", a)
	}
	// Two platform seats live, one revoked, one ended, one of another plan.
	for _, r := range []struct {
		ref, status    string
		plan, end, rev int64
	}{{"s1", "active", 5, testNow + 10, 0}, {"s2", "past_due", 5, testNow + 10, 0}, {"s3", "active", 5, testNow + 10, testNow},
		{"s4", "active", 5, testNow - 10, 0}, {"s5", "active", 6, testNow + 10, 0}, {"s6", "canceled", 5, testNow + 10, 0}} {
		if _, err := s.DB.Exec(`INSERT INTO seat_orders(order_ref,instance_id,offer_id,plan_id,seats) VALUES(?,?,2,?,1)`, r.ref, "inst-a", r.plan); err != nil {
			t.Fatal(err)
		}
		if _, err := s.DB.Exec(`INSERT INTO seat_subscriptions VALUES(?,?,?,?,?)`, r.ref, "inst-a", r.status, r.end, r.rev); err != nil {
			t.Fatal(err)
		}
	}
	if a := av(); a.Remaining != 2 || a.Sold != 2 {
		t.Fatalf("platform sold: %+v", a)
	}
	// Node-local buyers of plan 5 count too; the upstream cap can be lower.
	if _, err := s.DB.Exec(`INSERT INTO instance_seat_reports VALUES('inst-a','{"used":5,"cap":6,"verified":true,"plans":{"5":1}}',?)`, testNow); err != nil {
		t.Fatal(err)
	}
	if a := av(); a.Remaining != 1 || a.Sold != 3 {
		t.Fatalf("with node report: %+v", a)
	}
	if _, err := s.DB.Exec(`UPDATE instance_seat_reports SET seats='{"used":6,"cap":6,"verified":true,"plans":{}}'`); err != nil {
		t.Fatal(err)
	}
	if a := av(); !a.SoldOut(1) {
		t.Fatalf("upstream full: %+v", a)
	}
	// Stale report: ignored.
	if _, err := s.DB.Exec(`UPDATE instance_seat_reports SET reported_at=?`, testNow-SeatReportFresh-1); err != nil {
		t.Fatal(err)
	}
	if a := av(); a.Remaining != 2 {
		t.Fatalf("stale: %+v", a)
	}
	// No maximum and no report: not limited.
	if a, _ := OfferAvailability(ctx, s.DB, "inst-a", Offer{PlanID: 9, Name: "other", Category: "Codex", Seats: 1}, testNow); a.Limited {
		t.Fatalf("unlimited: %+v", a)
	}
}

func TestDeletePlanOnlyWhenUnused(t *testing.T) {
	s := testService(t)
	capacityTables(t, s)
	for _, n := range []string{"a", "b"} {
		if err := s.SavePlan("owner", "inst-a", Plan{Name: n, Seats: 1, PriceMinor: 100, Currency: "USD", Period: "month"}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.DB.Exec(`UPDATE node_plans SET plan_id=3 WHERE name='a'`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB.Exec(`INSERT INTO instance_seat_reports VALUES('inst-a','{"used":1,"cap":0,"verified":false,"plans":{"3":1}}',?)`, testNow); err != nil {
		t.Fatal(err)
	}
	st, _ := s.Load("owner", "inst-a")
	a, b := st.Plans[0], st.Plans[1]
	if err := s.DeletePlan("owner", "inst-a", a.Ref); err != ErrPlanInUse {
		t.Fatalf("in use: %v", err)
	}
	if err := s.DeletePlan("other", "inst-a", b.Ref); err != ErrNotOwner {
		t.Fatalf("not owner: %v", err)
	}
	if err := s.DeletePlan("owner", "inst-a", b.Ref); err != nil {
		t.Fatal(err)
	}
	st2, _ := s.Load("owner", "inst-a")
	if len(st2.Plans) != 1 || st2.Plans[0].Ref != a.Ref || st2.Rev != st.Rev+1 {
		t.Fatalf("after: %+v rev %d->%d", st2.Plans, st.Rev, st2.Rev)
	}
	if err := s.DeletePlan("owner", "inst-a", b.Ref); err != ErrNoPlan {
		t.Fatalf("twice: %v", err)
	}
	if ErrorByCode("plan_in_use") != ErrPlanInUse || ErrorByCode("invalid_max_seats") != ErrMaxSeats {
		t.Fatal("codes")
	}
}

// Claude seat rule: ≤ 3 × the node's Claude Max accounts (1 when not
// reported); the default cap; the owner's own users do not reduce it; the
// node document carries the cap that divides the upstream capacity.
func TestClaudeSeatRule(t *testing.T) {
	s := testService(t)
	capacityTables(t, s)
	ctx := context.Background()
	K := int64(ClaudeSeatsPerMax)
	if K != 6 {
		t.Fatal("Kris 2026-12-10: 6 Claude seats per node")
	}
	if s.ClaudeLimit("inst-a") != K {
		t.Fatal("unknown accounts: one Max")
	}
	if err := s.SavePlan("owner", "inst-a", Plan{Name: "Claude 席位", AICategory: "Claude", Seats: 1, PriceMinor: 4947, Currency: "USD", Period: "month", Enabled: true, MaxSeatsTotal: K + 1}); err == nil || err.Error() != ErrSeatRule.Code {
		t.Fatalf("K+1 on one Max: %v", err)
	}
	if err := s.SavePlan("owner", "inst-a", Plan{Name: "Claude 席位", AICategory: "Claude", Seats: 1, PriceMinor: 4947, Currency: "USD", Period: "month", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	st, _ := s.Load("owner", "inst-a")
	if st.Plans[0].MaxSeatsTotal != K {
		t.Fatalf("default cap: %d", st.Plans[0].MaxSeatsTotal)
	}
	// Two Max accounts reported: 2K; the node's own users (used 8 of cap 8)
	// do not reduce a Claude plan.
	if _, err := s.DB.Exec(`INSERT INTO instance_seat_reports VALUES('inst-a','{"used":8,"cap":8,"verified":true,"plans":{},"claude_max":2}',?)`, testNow); err != nil {
		t.Fatal(err)
	}
	if s.ClaudeLimit("inst-a") != 2*K {
		t.Fatal("two Max: 2K")
	}
	a, err := OfferAvailability(ctx, s.DB, "inst-a", Offer{PlanID: 5, Name: "Claude 席位", Category: "Claude", Seats: 1}, testNow)
	if err != nil || a.Remaining != K || a.Max != K {
		t.Fatalf("claude plan: %+v %v", a, err)
	}
	// K sold: the next purchase is refused.
	for i := int64(0); i < K; i++ {
		r := "c" + string(rune('a'+i))
		_, _ = s.DB.Exec(`INSERT INTO seat_orders(order_ref,instance_id,offer_id,plan_id,seats) VALUES(?,?,2,5,1)`, r, "inst-a")
		_, _ = s.DB.Exec(`INSERT INTO seat_subscriptions VALUES(?,?,'active',?,0)`, r, "inst-a", testNow+10)
	}
	if a, _ := OfferAvailability(ctx, s.DB, "inst-a", Offer{PlanID: 5, Name: "Claude 席位", Category: "Claude", Seats: 1}, testNow); !a.SoldOut(1) {
		t.Fatalf("over cap: %+v", a)
	}
	// A Claude offer the main site does not manage still follows the rule.
	if a, _ := OfferAvailability(ctx, s.DB, "inst-a", Offer{PlanID: 8, Name: "x", Category: "Claude · Codex", Seats: 1}, testNow); a.Max != 2*K {
		t.Fatalf("unmanaged claude: %+v", a)
	}
}

// Kris 2026-11-21: the Claude Max limit is per NODE, across all its
// Claude plans (Hanoi sold 5 against a limit of 3 with several plans).
func TestClaudeLimitIsNodeWide(t *testing.T) {
	s := testService(t)
	capacityTables(t, s)
	ctx := context.Background()
	K := int64(ClaudeSeatsPerMax)
	if _, err := s.DB.Exec(`CREATE TABLE IF NOT EXISTS instance_public_offers(instance_id TEXT PRIMARY KEY,owner_id TEXT NOT NULL,device_id TEXT NOT NULL,offers TEXT NOT NULL,offer_count INTEGER NOT NULL,reported_at INTEGER NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB.Exec(`INSERT INTO instance_public_offers VALUES('inst-a','owner','dev',?,2,?)`,
		`[{"id":1,"plan_id":5,"name":"Claude 席位","ai_category":"Claude","seats":1},{"id":2,"plan_id":6,"name":"测试席位","ai_category":"Claude · Codex","seats":1},{"id":3,"plan_id":7,"name":"Codex","ai_category":"Codex","seats":1}]`, testNow); err != nil {
		t.Fatal(err)
	}
	n := 0
	sell := func(plan int64) {
		t.Helper()
		n++
		ref := "s" + string(rune('a'+n))
		if _, err := s.DB.Exec(`INSERT INTO seat_orders(order_ref,instance_id,offer_id,plan_id,seats) VALUES(?,?,1,?,1)`, ref, "inst-a", plan); err != nil {
			t.Fatal(err)
		}
		if _, err := s.DB.Exec(`INSERT INTO seat_subscriptions VALUES(?,?,'active',?,0)`, ref, "inst-a", testNow+10); err != nil {
			t.Fatal(err)
		}
	}
	avail := func(plan int64, name, cat string) Availability {
		t.Helper()
		a, err := OfferAvailability(ctx, s.DB, "inst-a", Offer{PlanID: plan, Name: name, Category: cat, Seats: 1}, testNow)
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	for i := int64(0); i < K-1; i++ {
		sell(5)
	}
	if a := avail(6, "测试席位", "Claude · Codex"); a.Remaining != 1 || !a.ClaudeNode || a.ClaudeLeft != 1 || a.ClaudeLimit != K {
		t.Fatalf("one node-wide seat left: %+v", a)
	}
	sell(6)
	for _, p := range []struct {
		id        int64
		name, cat string
	}{{5, "Claude 席位", "Claude"}, {6, "测试席位", "Claude · Codex"}} {
		if a := avail(p.id, p.name, p.cat); !a.SoldOut(1) {
			t.Fatalf("plan %d must be sold out node-wide: %+v", p.id, a)
		}
	}
	// A non-Claude plan is not limited by the Claude rule.
	if a := avail(7, "Codex", "Codex"); a.ClaudeNode || a.SoldOut(1) {
		t.Fatalf("codex plan: %+v", a)
	}
	// Over the limit (existing seats stay): left is negative, still sold out.
	sell(6)
	if a := avail(5, "Claude 席位", "Claude"); !a.SoldOut(1) || a.ClaudeLeft != -1 {
		t.Fatalf("oversold node: %+v", a)
	}
}

func TestClaudePlanEditorSharesTheNodeLimit(t *testing.T) {
	s := testService(t)
	capacityTables(t, s)
	K := int64(ClaudeSeatsPerMax)
	plan := func(name string, max int64, enabled bool) Plan {
		return Plan{Name: name, AICategory: "Claude", Seats: 1, PriceMinor: 4947, Currency: "USD", Period: "month", Enabled: enabled, MaxSeatsTotal: max}
	}
	if err := s.SavePlan("owner", "inst-a", plan("Claude A", K-1, true)); err != nil {
		t.Fatal(err)
	}
	// One Max = K seats; plan A takes K-1, so B defaults to 1 and cannot take 2.
	if err := s.SavePlan("owner", "inst-a", plan("Claude B", 2, true)); err == nil || err.Error() != ErrSeatRule.Code {
		t.Fatalf("B over the node-wide limit: %v", err)
	} else if e, ok := err.(*Error); !ok || !strings.Contains(e.Text("zh"), "最多还能设 1 个") || !strings.Contains(e.Text("en"), "at most 1.") {
		t.Fatalf("message must give node-wide numbers: %v", err)
	}
	if err := s.SavePlan("owner", "inst-a", plan("Claude B", 0, true)); err != nil {
		t.Fatal(err)
	}
	st, _ := s.Load("owner", "inst-a")
	if st.Plans[1].MaxSeatsTotal != 1 {
		t.Fatalf("B default cap: %d", st.Plans[1].MaxSeatsTotal)
	}
	// The node is now full: a third enabled Claude plan is refused, a
	// withdrawn one may be saved.
	if err := s.SavePlan("owner", "inst-a", plan("Claude C", 0, true)); err == nil || err.Error() != ErrSeatRule.Code {
		t.Fatalf("C on a full node: %v", err)
	}
	if err := s.SavePlan("owner", "inst-a", plan("Claude C", 0, false)); err != nil {
		t.Fatalf("withdrawn C: %v", err)
	}
	if limit, others, allowed := s.ClaudeRoom("inst-a", ""); limit != K || others != K || allowed != 0 {
		t.Fatalf("room %d %d %d", limit, others, allowed)
	}
	// Editing A keeps its own share available.
	ref := st.Plans[0].Ref
	if limit, others, allowed := s.ClaudeRoom("inst-a", ref); limit != K || others != 1 || allowed != K-1 {
		t.Fatalf("room for A %d %d %d", limit, others, allowed)
	}
}
