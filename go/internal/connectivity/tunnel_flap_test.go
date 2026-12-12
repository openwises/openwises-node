package connectivity

import "testing"

// #27: a transient tunnel not-ready must not unpublish a node.

func flapSetup(t *testing.T) (*registryTest, *fakeTunnel, *fakePublisher, func() (string, error)) {
	t.Helper()
	rt := newRegistryTest(t, "tunnel")
	if _, err := rt.reg.Enroll("instance-A", testOwnerID, []string{"100.64.0.1"}, nil, nil, true); err != nil {
		t.Fatal(err)
	}
	tun := &fakeTunnel{ready: true}
	pub := &fakePublisher{}
	rec := func() (string, error) {
		return rt.reg.Reconcile("instance-A", testOwnerID, rt.ports(nil, &fakeVerifier{}, pub, tun))
	}
	if got, err := rec(); err != nil || got != "published" {
		t.Fatalf("initial publish = %q, %v", got, err)
	}
	return rt, tun, pub, rec
}

func streakOf(t *testing.T, r *Registry) (int64, int64) {
	t.Helper()
	var c, s int64
	if err := r.queryRow(`SELECT tunnel_unready_count, tunnel_unready_since FROM onboarding WHERE instance_id = ?`,
		"instance-A").Scan(&c, &s); err != nil {
		t.Fatal(err)
	}
	return c, s
}

func TestTunnelFlapSingleNotReadyKeepsPublication(t *testing.T) {
	rt, tun, pub, rec := flapSetup(t)
	tun.ready = false
	*rt.clockVal += 5
	got, err := rec()
	if err != nil || got != "tunnel_degraded" || len(pub.withdraws) != 0 {
		t.Fatalf("single not-ready = %q, %v, withdraws %d", got, err, len(pub.withdraws))
	}
	if c, s := streakOf(t, rt.reg); c != 1 || s != *rt.clockVal {
		t.Fatalf("streak = %d since %d", c, s)
	}
}

func TestTunnelFlapSustainedWithdraws(t *testing.T) {
	rt, tun, pub, rec := flapSetup(t)
	tun.ready = false
	start := *rt.clockVal + 1
	*rt.clockVal = start
	// Many answers inside the window: count passes N, still no withdraw.
	for i := 0; i < 5; i++ {
		got, err := rec()
		if err != nil || got != "tunnel_degraded" || len(pub.withdraws) != 0 {
			t.Fatalf("answer %d = %q, %v, withdraws %d", i, got, err, len(pub.withdraws))
		}
		*rt.clockVal += 60
	}
	// Window elapsed but only matters with N reached: it is.
	*rt.clockVal = start + TunnelUnreadyWithdrawWindow - 1
	if got, _ := rec(); got != "tunnel_degraded" || len(pub.withdraws) != 0 {
		t.Fatalf("just before window = %q, withdraws %d", got, len(pub.withdraws))
	}
	*rt.clockVal = start + TunnelUnreadyWithdrawWindow
	got, err := rec()
	if err != nil || got != "awaiting_connector" || len(pub.withdraws) != 1 {
		t.Fatalf("sustained = %q, %v, withdraws %d", got, err, len(pub.withdraws))
	}
}

func TestTunnelFlapWindowWithoutCountDoesNotWithdraw(t *testing.T) {
	rt, tun, pub, rec := flapSetup(t)
	tun.ready = false
	for i := 0; i < TunnelUnreadyWithdrawCount-1; i++ {
		if got, _ := rec(); got != "tunnel_degraded" {
			t.Fatalf("answer %d = %q", i, got)
		}
		*rt.clockVal += TunnelUnreadyWithdrawWindow
	}
	if len(pub.withdraws) != 0 {
		t.Fatalf("withdrew with %d answers", TunnelUnreadyWithdrawCount-1)
	}
	if got, _ := rec(); got != "awaiting_connector" || len(pub.withdraws) != 1 {
		t.Fatalf("Nth answer past window = %q, withdraws %d", got, len(pub.withdraws))
	}
}

func TestTunnelFlapRecoveryResets(t *testing.T) {
	rt, tun, pub, rec := flapSetup(t)
	tun.ready = false
	for i := 0; i < 4; i++ {
		rec()
		*rt.clockVal += 100
	}
	if len(pub.withdraws) != 0 {
		t.Fatalf("withdrew inside the window")
	}
	tun.ready = true
	if got, err := rec(); err != nil || got != "published" {
		t.Fatalf("recovery = %q, %v", got, err)
	}
	if c, s := streakOf(t, rt.reg); c != 0 || s != 0 {
		t.Fatalf("streak after recovery = %d since %d", c, s)
	}
	// A new failure starts a fresh streak: old age does not count.
	tun.ready = false
	*rt.clockVal += TunnelUnreadyWithdrawWindow
	for i := 0; i < TunnelUnreadyWithdrawCount; i++ {
		rec()
	}
	if len(pub.withdraws) != 0 {
		t.Fatalf("new streak withdrew: %d", len(pub.withdraws))
	}
}

func TestTunnelFlapStreakSurvivesRestart(t *testing.T) {
	rt, tun, pub, rec := flapSetup(t)
	tun.ready = false
	start := *rt.clockVal
	for i := 0; i < 2; i++ {
		rec()
		*rt.clockVal += 60
	}
	reg2, err := NewRegistry(rt.reg.dbPathForTest(), "example.invalid", rt.authority,
		func() int64 { return *rt.clockVal }, true, "tunnel", nil, rt.reg.countryLookup)
	if err != nil {
		t.Fatal(err)
	}
	if err := reg2.Initialize(); err != nil {
		t.Fatal(err)
	}
	if c, s := streakOf(t, reg2); c != 2 || s != start {
		t.Fatalf("streak after restart = %d since %d", c, s)
	}
	*rt.clockVal = start + TunnelUnreadyWithdrawWindow
	got, err := reg2.Reconcile("instance-A", testOwnerID, rt.ports(nil, &fakeVerifier{}, pub, tun))
	if err != nil || got != "awaiting_connector" || len(pub.withdraws) != 1 {
		t.Fatalf("after restart = %q, %v, withdraws %d", got, err, len(pub.withdraws))
	}
}

func TestTunnelFlapClockRollback(t *testing.T) {
	rt, tun, pub, rec := flapSetup(t)
	tun.ready = false
	*rt.clockVal += 2 * TunnelUnreadyWithdrawWindow
	start := *rt.clockVal
	for i := 0; i < TunnelUnreadyWithdrawCount; i++ {
		rec()
	}
	// Clock jumps back before the streak start (still after last_seen):
	// not elapsed, not healthy.
	*rt.clockVal = start - TunnelUnreadyWithdrawWindow
	for i := 0; i < 3; i++ {
		got, err := rec()
		if err != nil || got != "tunnel_degraded" || len(pub.withdraws) != 0 {
			t.Fatalf("rollback answer %d = %q, %v, withdraws %d", i, got, err, len(pub.withdraws))
		}
	}
	if c, s := streakOf(t, rt.reg); c != int64(TunnelUnreadyWithdrawCount+3) || s != start {
		t.Fatalf("streak after rollback = %d since %d (want kept)", c, s)
	}
	if e, _ := rt.reg.PublicEntry("instance-A"); e != nil {
		t.Fatalf("degraded instance has a public entry: %+v", e)
	}
	// Clock comes back: the original streak start still governs.
	*rt.clockVal = start + TunnelUnreadyWithdrawWindow
	if got, _ := rec(); got != "awaiting_connector" || len(pub.withdraws) != 1 {
		t.Fatalf("after clock recovery = %q, withdraws %d", got, len(pub.withdraws))
	}
}

func TestTunnelFlapSustainedPredicate(t *testing.T) {
	w := TunnelUnreadyWithdrawWindow
	for _, c := range []struct {
		count, since, now int64
		want              bool
	}{
		{3, 100, 100 + w, true},
		{2, 100, 100 + w, false},
		{3, 100, 100 + w - 1, false},
		{3, 100, 99, false},
		{3, 0, 100 + w, false},
	} {
		if got := tunnelUnreadySustained(c.count, c.since, c.now); got != c.want {
			t.Fatalf("sustained(%d,%d,%d) = %v", c.count, c.since, c.now, got)
		}
	}
}

func TestTunnelFlapStorageErrorFailsSafe(t *testing.T) {
	rt, tun, pub, _ := flapSetup(t)
	if _, err := rt.reg.db.Exec(`ALTER TABLE onboarding DROP COLUMN tunnel_unready_count`); err != nil {
		t.Fatal(err)
	}
	for _, ready := range []bool{false, true} {
		tun.ready = ready
		*rt.clockVal += TunnelUnreadyWithdrawWindow
		before := len(pub.publishes)
		got, verdict, err := rt.reg.ReconcileClassified("instance-A", testOwnerID, rt.ports(nil, &fakeVerifier{}, pub, tun))
		if err != nil || got != "retry" || verdict != VerdictNonAuthority ||
			len(pub.withdraws) != 0 || len(pub.publishes) != before {
			t.Fatalf("ready=%v storage error = %q, %v, %v, withdraws %d publishes %d",
				ready, got, verdict, err, len(pub.withdraws), len(pub.publishes)-before)
		}
		row, _ := rt.reg.getRow("instance-A")
		if row["state"] != "reserved" {
			t.Fatalf("ready=%v state = %v", ready, row["state"])
		}
	}
}

func TestTunnelFlapConsentOffWithdrawsImmediately(t *testing.T) {
	rt, tun, pub, rec := flapSetup(t)
	tun.ready = false
	rec()
	if _, err := rt.reg.db.Exec(`UPDATE onboarding SET consent = 0 WHERE instance_id = ?`, "instance-A"); err != nil {
		t.Fatal(err)
	}
	got, verdict, err := rt.reg.ReconcileClassified("instance-A", testOwnerID, rt.ports(nil, &fakeVerifier{}, pub, tun))
	if err != nil || got != "unpublished" || verdict != VerdictDeny || len(pub.withdraws) != 1 {
		t.Fatalf("consent off = %q, %v, %v, withdraws %d", got, verdict, err, len(pub.withdraws))
	}
	// Revoked authority is a Deny at once, streak or not (the
	// scheduler's Deny path withdraws).
	rt2, tun2, pub2, _ := flapSetup(t)
	tun2.ready = false
	rt2.authority.snap.Status = "revoked"
	if _, verdict, _ := rt2.reg.ReconcileClassified("instance-A", testOwnerID, rt2.ports(nil, &fakeVerifier{}, pub2, tun2)); verdict != VerdictDeny {
		t.Fatalf("revoked verdict = %v", verdict)
	}
}
