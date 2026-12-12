package licensing

// #26 F1 S2: the center rotation-op state machine (contract R1..R4).
// Synthetic SQLite, synthetic keys, the enrollEnv fake clock; the
// writer barrier is a bounded test hook between proof reservation
// (t_res) and BEGIN IMMEDIATE (t_w).

import (
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"openwises/platform/internal/nodeidentity"
)

var (
	f1ID1 = strings.Repeat("A", 43)
	f1ID2 = strings.Repeat("B", 43)
)

func newRotEnv(t *testing.T) (*enrollEnv, *identity.TokenResult) {
	t.Helper()
	env := newEnrollEnv(t, enrollEnvOpts{})
	if err := env.store.InitRotationSchema(); err != nil {
		t.Fatal(err)
	}
	_, grant := env.connected(t)
	return env, grant
}

// setBarrier installs the writer barrier for this test only.
func setBarrier(t *testing.T, fn func(string)) {
	t.Helper()
	rotationWriterBarrier = fn
	t.Cleanup(func() { rotationWriterBarrier = nil })
}

func (e *enrollEnv) rot(t *testing.T, refresh, id string) (*identity.TokenResult, error) {
	t.Helper()
	return e.service.RefreshOp(refresh, identity.InstanceClientID, id,
		e.proof(t, TokenPath, proofOpts{}), "synthetic-peer")
}

func (e *enrollEnv) hb(t *testing.T, access string) error {
	t.Helper()
	*e.clock++
	_, err := e.service.Heartbeat(access, e.proof(t, HeartbeatPath, proofOpts{access: &access}),
		heartbeatPayload(nil), "synthetic-peer")
	return err
}

func (e *enrollEnv) dg(t *testing.T, v string) string {
	t.Helper()
	d, err := e.store.Digest(v)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func (e *enrollEnv) tokRows(t *testing.T, g *identity.TokenResult) int64 {
	t.Helper()
	return e.queryInt(t, "SELECT count(*) FROM instance_identity_tokens WHERE digest IN (?,?)",
		e.dg(t, g.AccessToken), e.dg(t, g.RefreshToken))
}

func (e *enrollEnv) opState(t *testing.T) (state string, mint, confirmed int64, reason string) {
	t.Helper()
	raw, err := e.factory()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = raw.Close() }()
	var conf, why any
	if err := raw.QueryRow("SELECT state, mint_count, confirmed_generation, closed_reason FROM instance_rotation_ops").
		Scan(&state, &mint, &conf, &why); err != nil {
		t.Fatalf("op row: %v", err)
	}
	if v, ok := conf.(int64); ok {
		confirmed = v
	}
	if v, ok := why.(string); ok {
		reason = v
	}
	return
}

func (e *enrollEnv) audits(t *testing.T, kind string) int64 {
	t.Helper()
	return e.queryInt(t, "SELECT count(*) FROM synthetic_audit WHERE kind=?", kind)
}

func (e *enrollEnv) revokedDevices(t *testing.T) int64 {
	t.Helper()
	return e.queryInt(t, "SELECT count(*) FROM instance_identity_devices WHERE revoked_at IS NOT NULL")
}

func (e *enrollEnv) unused(t *testing.T, refresh string) int64 {
	t.Helper()
	return e.queryInt(t, "SELECT count(*) FROM instance_identity_tokens WHERE digest=? AND used_at IS NULL", e.dg(t, refresh))
}

func wantGrant(t *testing.T, g *identity.TokenResult, err error) *identity.TokenResult {
	t.Helper()
	if err != nil || g == nil {
		t.Fatalf("want grant, got %v", err)
	}
	return g
}

func must(t *testing.T) func(*identity.TokenResult, error) *identity.TokenResult {
	return func(g *identity.TokenResult, err error) *identity.TokenResult {
		t.Helper()
		return wantGrant(t, g, err)
	}
}

// M1: first ISSUE stores digests only and is one op with g=1.
func TestF1S2FirstIssue(t *testing.T) {
	env, grant := newRotEnv(t)
	t0 := *env.clock
	g1 := must(t)(env.rot(t, grant.RefreshToken, f1ID1))
	if g1.TokenType != "DPoP" || len(g1.Scope) == 0 || g1.Site != enrollOrigin {
		t.Fatalf("grant shape %+v", g1)
	}
	state, mint, _, _ := env.opState(t)
	if state != "ISSUED" || mint != 1 {
		t.Fatalf("op %s/%d", state, mint)
	}
	if n := env.queryInt(t, "SELECT count(*) FROM instance_rotation_ops WHERE issued_at=? AND first_reserved_at=? AND rotation_digest=? AND old_refresh_digest=?",
		t0, t0, env.dg(t, f1ID1), env.dg(t, grant.RefreshToken)); n != 1 {
		t.Fatalf("op snapshot row %d", n)
	}
	if n := env.queryInt(t, "SELECT count(*) FROM instance_rotation_results WHERE generation=1 AND access_digest=? AND refresh_digest=?",
		env.dg(t, g1.AccessToken), env.dg(t, g1.RefreshToken)); n != 1 {
		t.Fatalf("result row %d", n)
	}
	if dump := env.dumpTables(t, "instance_rotation_ops", "instance_rotation_results"); strings.Contains(dump, g1.AccessToken) ||
		strings.Contains(dump, g1.RefreshToken) || strings.Contains(dump, f1ID1) {
		t.Fatal("plaintext stored in rotation tables")
	}
	if env.unused(t, grant.RefreshToken) != 0 || env.audits(t, "rotated") != 1 || env.revokedDevices(t) != 0 {
		t.Fatal("first ISSUE side effects")
	}
	if err := env.hb(t, g1.AccessToken); err != nil {
		t.Fatalf("G1 heartbeat: %v", err)
	}
	if state, _, conf, _ := env.opState(t); state != "CONFIRMED" || conf != 1 {
		t.Fatalf("after use %s/%d", state, conf)
	}
}

// M2/M3: the queue gate precedes the first ISSUE; 119 fresh, 120
// stale; deadlines use t_w read after BEGIN IMMEDIATE.
func TestF1S2QueueGateFirstIssue(t *testing.T) {
	for _, tc := range []struct {
		delay int64
		fresh bool
	}{{119, true}, {120, false}} {
		env, grant := newRotEnv(t)
		t0 := *env.clock
		delay := tc.delay
		setBarrier(t, func(string) { *env.clock += delay })
		tokensBefore := env.queryInt(t, "SELECT count(*) FROM instance_identity_tokens")
		g, err := env.rot(t, grant.RefreshToken, f1ID1)
		if tc.fresh {
			wantGrant(t, g, err)
			if n := env.queryInt(t, "SELECT count(*) FROM instance_rotation_ops WHERE issued_at=? AND first_reserved_at=?", t0+119, t0); n != 1 {
				t.Fatalf("issued_at not t_w: %d", n)
			}
			continue
		}
		wantPairingErr(t, err, "invalid_grant")
		if env.queryInt(t, "SELECT count(*) FROM instance_rotation_ops") != 0 ||
			env.queryInt(t, "SELECT count(*) FROM instance_rotation_results") != 0 ||
			env.queryInt(t, "SELECT count(*) FROM instance_identity_tokens") != tokensBefore ||
			env.unused(t, grant.RefreshToken) != 1 || env.revokedDevices(t) != 0 ||
			env.audits(t, "rotation_stale_queue") != 1 || env.audits(t, "rotated") != 0 {
			t.Fatal("stale first ISSUE changed state")
		}
		rotationWriterBarrier = nil
		must(t)(env.rot(t, grant.RefreshToken, f1ID1))
	}
}

// M2 sibling path: t_w = t_res+119 mints g2, t_w = t_res+120 is stale.
func TestF1S2QueueGateSibling(t *testing.T) {
	for _, tc := range []struct {
		delay int64
		mint  int64
	}{{119, 2}, {120, 1}} {
		env, grant := newRotEnv(t)
		g1 := must(t)(env.rot(t, grant.RefreshToken, f1ID1))
		delay := tc.delay
		setBarrier(t, func(string) { *env.clock += delay })
		g, err := env.rot(t, grant.RefreshToken, f1ID1)
		if tc.mint == 2 {
			wantGrant(t, g, err)
		} else {
			wantPairingErr(t, err, "invalid_grant")
			if state, _, _, _ := env.opState(t); env.audits(t, "rotation_stale_queue") != 1 || state != "ISSUED" || env.tokRows(t, g1) != 2 {
				t.Fatal("stale sibling request changed op or rows")
			}
		}
		if _, mint, _, _ := env.opState(t); mint != tc.mint || env.revokedDevices(t) != 0 {
			t.Fatalf("delay %d mint %d revoked %d", delay, mint, env.revokedDevices(t))
		}
	}
}

// pausedRot starts a rotation whose proof is reserved now and which
// then blocks at the writer barrier until release is closed.
type pausedRot struct {
	release chan struct{}
	done    chan error
}

func (e *enrollEnv) startPaused(t *testing.T, refresh, id string) *pausedRot {
	t.Helper()
	p := &pausedRot{release: make(chan struct{}), done: make(chan error, 1)}
	reached := make(chan struct{})
	var first atomic.Bool
	first.Store(true)
	setBarrier(t, func(string) {
		if first.CompareAndSwap(true, false) {
			close(reached)
			<-p.release
		}
	})
	proof := e.proof(t, TokenPath, proofOpts{})
	go func() {
		_, err := e.service.RefreshOp(refresh, identity.InstanceClientID, id, proof, "synthetic-peer")
		p.done <- err
	}()
	select {
	case <-reached:
	case <-time.After(10 * time.Second):
		t.Fatal("paused request never reached the barrier")
	}
	return p
}

func (p *pausedRot) finish(t *testing.T) error {
	t.Helper()
	close(p.release)
	select {
	case err := <-p.done:
		return err
	case <-time.After(10 * time.Second):
		t.Fatal("paused request did not finish")
		return nil
	}
}

// M4: A reserved at 0 and paused; B first-ISSUEs at 20; G1 used at 21
// (or not); A's writer at 30 -> preissue_ignored: no mint, no revoke.
func TestF1S2PreissueLateANonRevoking(t *testing.T) {
	for _, confirm := range []bool{true, false} {
		env, grant := newRotEnv(t)
		t0 := *env.clock
		a := env.startPaused(t, grant.RefreshToken, f1ID1)
		*env.clock = t0 + 20
		g1 := must(t)(env.rot(t, grant.RefreshToken, f1ID1))
		if confirm {
			*env.clock = t0 + 20
			if err := env.hb(t, g1.AccessToken); err != nil {
				t.Fatal(err)
			}
		}
		*env.clock = t0 + 30
		wantPairingErr(t, a.finish(t), "invalid_grant")
		state, mint, _, _ := env.opState(t)
		if mint != 1 || env.revokedDevices(t) != 0 || env.audits(t, "rotation_preissue_ignored") != 1 ||
			env.audits(t, "replay_revoked") != 0 {
			t.Fatalf("confirm=%v: mint %d revoked %d", confirm, mint, env.revokedDevices(t))
		}
		if confirm != (state == "CONFIRMED") {
			t.Fatalf("state %s", state)
		}
		if err := env.hb(t, g1.AccessToken); err != nil {
			t.Fatalf("G1 after late A: %v", err)
		}
	}
}

// M5: siblings never invalidate each other; M <= 3 then a
// non-revoking attempts_exhausted; exhaustion still confirms.
func TestF1S2SiblingsBudgetAndConfirm(t *testing.T) {
	env, grant := newRotEnv(t)
	var gens []*identity.TokenResult
	for i := 0; i < 3; i++ {
		gens = append(gens, must(t)(env.rot(t, grant.RefreshToken, f1ID1)))
		*env.clock += 5
	}
	_, err := env.rot(t, grant.RefreshToken, f1ID1)
	wantPairingErr(t, err, "invalid_grant")
	if _, mint, _, _ := env.opState(t); mint != 3 || env.audits(t, "rotation_attempts_exhausted") != 1 || env.revokedDevices(t) != 0 {
		t.Fatal("budget")
	}
	for i, g := range gens {
		if env.tokRows(t, g) != 2 {
			t.Fatalf("generation %d invalidated before confirmation", i+1)
		}
	}
	if err := env.hb(t, gens[2].AccessToken); err != nil {
		t.Fatalf("confirm g3 after exhaustion: %v", err)
	}
	if state, _, conf, _ := env.opState(t); state != "CONFIRMED" || conf != 3 {
		t.Fatalf("%s/%d", state, conf)
	}
	for i := 0; i < 2; i++ {
		if env.tokRows(t, gens[i]) != 0 {
			t.Fatalf("sibling %d rows not deleted", i+1)
		}
		wantPairingErr(t, env.hb(t, gens[i].AccessToken), "invalid_token")
		_, err := env.service.Refresh(gens[i].RefreshToken, identity.InstanceClientID, env.proof(t, TokenPath, proofOpts{}), "synthetic-peer")
		wantPairingErr(t, err, "invalid_grant")
	}
	if env.revokedDevices(t) != 0 || env.tokRows(t, gens[2]) != 2 {
		t.Fatal("winner affected")
	}
	if err := env.hb(t, gens[2].AccessToken); err != nil {
		t.Fatal(err)
	}
}

func (e *enrollEnv) wantRevokedClosed(t *testing.T, gens ...*identity.TokenResult) {
	t.Helper()
	if e.revokedDevices(t) != 1 || e.audits(t, "replay_revoked") != 1 {
		t.Fatalf("not revoked: %d", e.revokedDevices(t))
	}
	if e.queryInt(t, "SELECT count(*) FROM instance_rotation_ops WHERE state='CONFIRMED' OR state='ISSUED'") != 0 {
		t.Fatal("op not closed on revocation")
	}
	for _, g := range gens {
		if e.tokRows(t, g) != 0 {
			t.Fatal("generation rows survive revocation close")
		}
	}
}

// M6: true replays stay revoking.
func TestF1S2ReplayRevocations(t *testing.T) {
	t.Run("upper_window", func(t *testing.T) {
		env, grant := newRotEnv(t)
		g1 := must(t)(env.rot(t, grant.RefreshToken, f1ID1))
		*env.clock += 120
		_, err := env.rot(t, grant.RefreshToken, f1ID1)
		wantPairingErr(t, err, "invalid_grant")
		env.wantRevokedClosed(t, g1)
		if _, _, _, why := env.opState(t); why != "revoked" {
			t.Fatalf("reason %q", why)
		}
	})
	t.Run("lower_window_even_if_stale", func(t *testing.T) {
		env, grant := newRotEnv(t)
		t0 := *env.clock
		a := env.startPaused(t, grant.RefreshToken, f1ID1)
		*env.clock = t0 + 121
		g1 := must(t)(env.rot(t, grant.RefreshToken, f1ID1))
		wantPairingErr(t, a.finish(t), "invalid_grant")
		env.wantRevokedClosed(t, g1)
	})
	t.Run("upper_window_minus_one_not_revoked", func(t *testing.T) {
		env, grant := newRotEnv(t)
		must(t)(env.rot(t, grant.RefreshToken, f1ID1))
		*env.clock += 119
		must(t)(env.rot(t, grant.RefreshToken, f1ID1))
		if env.revokedDevices(t) != 0 {
			t.Fatal("revoked inside window")
		}
	})
	t.Run("wrong_rotation_id", func(t *testing.T) {
		env, grant := newRotEnv(t)
		g1 := must(t)(env.rot(t, grant.RefreshToken, f1ID1))
		_, err := env.rot(t, grant.RefreshToken, f1ID2)
		wantPairingErr(t, err, "invalid_grant")
		env.wantRevokedClosed(t, g1)
	})
	t.Run("used_refresh_no_op", func(t *testing.T) {
		env, grant := newRotEnv(t)
		must(t)(env.service.Refresh(grant.RefreshToken, identity.InstanceClientID, env.proof(t, TokenPath, proofOpts{}), "synthetic-peer"))
		_, err := env.rot(t, grant.RefreshToken, f1ID1)
		wantPairingErr(t, err, "invalid_grant")
		if env.revokedDevices(t) != 1 || env.queryInt(t, "SELECT count(*) FROM instance_rotation_ops") != 0 {
			t.Fatal("used refresh without op not revoked")
		}
	})
	for _, stale := range []bool{false, true} {
		name := "binding_change_op_present"
		if stale {
			name += "_stale"
		}
		t.Run(name, func(t *testing.T) {
			env, grant := newRotEnv(t)
			g1 := must(t)(env.rot(t, grant.RefreshToken, f1ID1))
			env.snapshots["instance-A"].Revision = 4
			if stale {
				setBarrier(t, func(string) { *env.clock += 120 })
			}
			_, err := env.rot(t, grant.RefreshToken, f1ID1)
			wantPairingErr(t, err, "invalid_grant")
			env.wantRevokedClosed(t, g1)
		})
	}
	t.Run("binding_change_op_absent_not_revoked", func(t *testing.T) {
		env, grant := newRotEnv(t)
		env.snapshots["instance-A"].Revision = 4
		_, err := env.rot(t, grant.RefreshToken, f1ID1)
		wantPairingErr(t, err, "binding_changed")
		if env.revokedDevices(t) != 0 || env.unused(t, grant.RefreshToken) != 1 ||
			env.queryInt(t, "SELECT count(*) FROM instance_rotation_ops") != 0 {
			t.Fatal("op-absent binding change side effects")
		}
	})
	t.Run("jkt_mismatch_soft", func(t *testing.T) {
		env, grant := newRotEnv(t)
		must(t)(env.rot(t, grant.RefreshToken, f1ID1))
		other := ecdsaKeyFromScalar(t, "0000000000000000000000000000000000000000000000000000000000001234")
		_, err := env.service.RefreshOp(grant.RefreshToken, identity.InstanceClientID, f1ID1,
			env.proof(t, TokenPath, proofOpts{key: other}), "synthetic-peer")
		wantPairingErr(t, err, "invalid_grant")
		if _, mint, _, _ := env.opState(t); mint != 1 || env.revokedDevices(t) != 0 {
			t.Fatal("jkt mismatch changed op or revoked")
		}
	})
}

// M7: a legitimate late request after CONFIRMED is ignored, not revoked.
func TestF1S2LateAfterConfirmed(t *testing.T) {
	env, grant := newRotEnv(t)
	g1 := must(t)(env.rot(t, grant.RefreshToken, f1ID1))
	if err := env.hb(t, g1.AccessToken); err != nil {
		t.Fatal(err)
	}
	*env.clock += 5
	_, err := env.rot(t, grant.RefreshToken, f1ID1)
	wantPairingErr(t, err, "invalid_grant")
	if env.revokedDevices(t) != 0 || env.audits(t, "rotation_late_ignored") != 1 {
		t.Fatal("late after confirm")
	}
	if state, mint, conf, _ := env.opState(t); state != "CONFIRMED" || mint != 1 || conf != 1 {
		t.Fatal("op changed")
	}
	if err := env.hb(t, g1.AccessToken); err != nil {
		t.Fatal(err)
	}
}

// M8: confirmation via refresh, and request-soft refusals that change
// nothing (scope, jkt, expired row) before a later valid confirm.
func TestF1S2ConfirmViaRefreshAndSoftRefusals(t *testing.T) {
	t.Run("refresh_confirms", func(t *testing.T) {
		env, grant := newRotEnv(t)
		g1 := must(t)(env.rot(t, grant.RefreshToken, f1ID1))
		*env.clock += 5
		g2 := must(t)(env.rot(t, grant.RefreshToken, f1ID1))
		next := must(t)(env.service.Refresh(g2.RefreshToken, identity.InstanceClientID, env.proof(t, TokenPath, proofOpts{}), "synthetic-peer"))
		if state, _, conf, _ := env.opState(t); state != "CONFIRMED" || conf != 2 {
			t.Fatalf("%s/%d", state, conf)
		}
		if env.tokRows(t, g1) != 0 {
			t.Fatal("sibling g1 not deleted")
		}
		wantPairingErr(t, env.hb(t, g1.AccessToken), "invalid_token")
		if err := env.hb(t, next.AccessToken); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("soft_refusals_change_nothing", func(t *testing.T) {
		env, grant := newRotEnv(t)
		g1 := must(t)(env.rot(t, grant.RefreshToken, f1ID1))
		*env.clock += 5
		g2 := must(t)(env.rot(t, grant.RefreshToken, f1ID1))
		check := func(label string) {
			t.Helper()
			if state, mint, _, _ := env.opState(t); state != "ISSUED" || mint != 2 || env.tokRows(t, g1) != 2 || env.tokRows(t, g2) != 2 {
				t.Fatalf("%s changed op/rows", label)
			}
		}
		proof, err := env.service.Proof(env.proof(t, HeartbeatPath, proofOpts{access: &g1.AccessToken}), HeartbeatPath, &g1.AccessToken, "synthetic-peer")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := env.store.Authorize(g1.AccessToken, proof, "workspace:remote", false); err == nil {
			t.Fatal("scope failure authorized")
		}
		check("scope")
		other := ecdsaKeyFromScalar(t, "0000000000000000000000000000000000000000000000000000000000004321")
		*env.clock++
		_, err = env.service.Heartbeat(g1.AccessToken, env.proof(t, HeartbeatPath, proofOpts{key: other, access: &g1.AccessToken}),
			heartbeatPayload(nil), "synthetic-peer")
		if err == nil {
			t.Fatal("wrong key authorized")
		}
		check("jkt")
		raw, _ := env.factory()
		if _, err := raw.Exec("UPDATE instance_identity_tokens SET expires_at=? WHERE digest=?", *env.clock, env.dg(t, g1.AccessToken)); err != nil {
			t.Fatal(err)
		}
		_ = raw.Close()
		wantPairingErr(t, env.hb(t, g1.AccessToken), "invalid_token")
		check("expired")
		if err := env.hb(t, g2.AccessToken); err != nil {
			t.Fatalf("later valid confirm: %v", err)
		}
		if state, _, conf, _ := env.opState(t); state != "CONFIRMED" || conf != 2 {
			t.Fatal("not confirmed")
		}
	})
}

// M9: W_c = 300 is enforced at use time, not by natural expiry.
func TestF1S2ConfirmWindow(t *testing.T) {
	for _, at := range []int64{299, 300} {
		env, grant := newRotEnv(t)
		t0 := *env.clock
		g1 := must(t)(env.rot(t, grant.RefreshToken, f1ID1))
		*env.clock = t0 + 45
		g2 := must(t)(env.rot(t, grant.RefreshToken, f1ID1))
		*env.clock = t0 + at - 1 // hb advances by one
		err := env.hb(t, g2.AccessToken)
		state, _, conf, why := env.opState(t)
		if at == 299 {
			if err != nil || state != "CONFIRMED" || conf != 2 {
				t.Fatalf("299: %v %s", err, state)
			}
			continue
		}
		wantPairingErr(t, err, "invalid_token")
		if state != "CLOSED" || why != "confirm_window_expired" || env.tokRows(t, g1) != 0 || env.tokRows(t, g2) != 0 || env.revokedDevices(t) != 0 {
			t.Fatalf("300: %s %s rows %d/%d", state, why, env.tokRows(t, g1), env.tokRows(t, g2))
		}
	}
}

// M10 (R4 W1): an invalidated sibling never closes a CONFIRMED op.
func TestF1S2DeletedSiblingKeepsWinner(t *testing.T) {
	for _, reinsert := range []bool{false, true} {
		env, grant := newRotEnv(t)
		g1 := must(t)(env.rot(t, grant.RefreshToken, f1ID1))
		*env.clock += 5
		g2 := must(t)(env.rot(t, grant.RefreshToken, f1ID1))
		if err := env.hb(t, g1.AccessToken); err != nil {
			t.Fatal(err)
		}
		if reinsert {
			raw, _ := env.factory()
			dev := env.queryInt(t, "SELECT count(*) FROM instance_identity_devices")
			if dev != 1 {
				t.Fatal("device count")
			}
			if _, err := raw.Exec("INSERT INTO instance_identity_tokens SELECT ?, 'access', id, ?, NULL FROM instance_identity_devices",
				env.dg(t, g2.AccessToken), *env.clock+200); err != nil {
				t.Fatal(err)
			}
			_ = raw.Close()
		}
		wantPairingErr(t, env.hb(t, g2.AccessToken), "invalid_token")
		if state, _, conf, _ := env.opState(t); state != "CONFIRMED" || conf != 1 || env.tokRows(t, g1) != 2 {
			t.Fatalf("reinsert=%v winner disturbed: %s/%d rows %d", reinsert, state, conf, env.tokRows(t, g1))
		}
		_, err := env.service.Refresh(g2.RefreshToken, identity.InstanceClientID, env.proof(t, TokenPath, proofOpts{}), "synthetic-peer")
		wantPairingErr(t, err, "invalid_grant")
		if err := env.hb(t, g1.AccessToken); err != nil {
			t.Fatalf("G1 after G2 refusal: %v", err)
		}
		if env.revokedDevices(t) != 0 {
			t.Fatal("revoked")
		}
	}
	t.Run("control_identity_revoked_closes", func(t *testing.T) {
		env, grant := newRotEnv(t)
		g1 := must(t)(env.rot(t, grant.RefreshToken, f1ID1))
		if err := env.hb(t, g1.AccessToken); err != nil {
			t.Fatal(err)
		}
		env.accounts[enrollOwner].PasswordStamp = "synthetic-stamp-changed"
		wantPairingErr(t, env.hb(t, g1.AccessToken), "device_revoked")
		if state, _, _, why := env.opState(t); state != "CLOSED" || why != "revoked" || env.tokRows(t, g1) != 0 {
			t.Fatalf("revoked confirmed op: %s %s", state, why)
		}
	})
	t.Run("control_binding_changed_closes", func(t *testing.T) {
		env, grant := newRotEnv(t)
		g1 := must(t)(env.rot(t, grant.RefreshToken, f1ID1))
		if err := env.hb(t, g1.AccessToken); err != nil {
			t.Fatal(err)
		}
		env.snapshots["instance-A"].Binding.OrderID = "order-Z"
		if err := env.hb(t, g1.AccessToken); err == nil {
			t.Fatal("binding change authorized")
		}
		if state, _, _, why := env.opState(t); state != "CLOSED" || why != "binding_changed" || env.tokRows(t, g1) != 0 {
			t.Fatalf("binding change on confirmed op: %s %s", state, why)
		}
	})
}

// M11: op/result/token in one transaction; failures roll back.
func TestF1S2TransactionRollback(t *testing.T) {
	t.Run("mint_failure", func(t *testing.T) {
		env, grant := newRotEnv(t)
		raw, _ := env.factory()
		if _, err := raw.Exec("CREATE TRIGGER f1_fail BEFORE INSERT ON instance_rotation_results BEGIN SELECT RAISE(ABORT,'synthetic'); END"); err != nil {
			t.Fatal(err)
		}
		tokens := env.queryInt(t, "SELECT count(*) FROM instance_identity_tokens")
		if _, err := env.rot(t, grant.RefreshToken, f1ID1); err == nil {
			t.Fatal("mint with failing result insert succeeded")
		}
		if env.queryInt(t, "SELECT count(*) FROM instance_rotation_ops") != 0 || env.unused(t, grant.RefreshToken) != 1 ||
			env.queryInt(t, "SELECT count(*) FROM instance_identity_tokens") != tokens || env.audits(t, "rotated") != 0 {
			t.Fatal("partial commit")
		}
		if _, err := raw.Exec("DROP TRIGGER f1_fail"); err != nil {
			t.Fatal(err)
		}
		_ = raw.Close()
		must(t)(env.rot(t, grant.RefreshToken, f1ID1))
	})
	t.Run("confirm_then_business_failure", func(t *testing.T) {
		env, grant := newRotEnv(t)
		g1 := must(t)(env.rot(t, grant.RefreshToken, f1ID1))
		g2 := must(t)(env.rot(t, grant.RefreshToken, f1ID1))
		if err := env.hb(t, grant.AccessToken); err != nil { // old access, sets last_issued_at
			t.Fatal(err)
		}
		*env.clock-- // same instant -> heartbeat_too_soon after authorization
		wantPairingErr(t, env.hb(t, g1.AccessToken), "heartbeat_too_soon")
		if state, mint, _, _ := env.opState(t); state != "ISSUED" || mint != 2 || env.tokRows(t, g2) != 2 {
			t.Fatal("confirmation survived a rolled-back business action")
		}
		if err := env.hb(t, g2.AccessToken); err != nil {
			t.Fatal(err)
		}
		if _, _, conf, _ := env.opState(t); conf != 2 {
			t.Fatal("later confirm")
		}
	})
}

// M12: legacy 3-field path with the schema present is unchanged.
func TestF1S2LegacyUnchangedWithSchema(t *testing.T) {
	env, grant := newRotEnv(t)
	must(t)(env.service.Refresh(grant.RefreshToken, identity.InstanceClientID, env.proof(t, TokenPath, proofOpts{}), "synthetic-peer"))
	_, err := env.service.Refresh(grant.RefreshToken, identity.InstanceClientID, env.proof(t, TokenPath, proofOpts{}), "synthetic-peer")
	wantPairingErr(t, err, "invalid_grant")
	if env.revokedDevices(t) != 1 || env.audits(t, "replay_revoked") != 1 ||
		env.queryInt(t, "SELECT count(*) FROM instance_rotation_ops") != 0 {
		t.Fatal("legacy replay changed")
	}
}

// M14: the explicit prune entry CLOSEs expired ISSUED ops and deletes
// their generation tokens before any op/result row is removed.
func TestF1S2Prune(t *testing.T) {
	env, grant := newRotEnv(t)
	t0 := *env.clock
	g1 := must(t)(env.rot(t, grant.RefreshToken, f1ID1))
	*env.clock = t0 + 299
	if err := env.store.PruneRotation(); err != nil {
		t.Fatal(err)
	}
	if state, _, _, _ := env.opState(t); state != "ISSUED" || env.tokRows(t, g1) != 2 {
		t.Fatal("pruned early")
	}
	*env.clock = t0 + 300
	if err := env.store.PruneRotation(); err != nil {
		t.Fatal(err)
	}
	if state, _, _, why := env.opState(t); state != "CLOSED" || why != "confirm_window_expired" || env.tokRows(t, g1) != 0 {
		t.Fatal("prune close")
	}
	*env.clock = t0 + 300 + identity.RefreshTTL + 1
	if err := env.store.PruneRotation(); err != nil {
		t.Fatal(err)
	}
	if env.queryInt(t, "SELECT count(*) FROM instance_rotation_ops") != 0 || env.queryInt(t, "SELECT count(*) FROM instance_rotation_results") != 0 {
		t.Fatal("old op rows kept")
	}
}

// M3: the sibling deadline is on t_w (writer clock), not on t_res.
func TestF1S2SiblingDeadlineUsesTW(t *testing.T) {
	env, grant := newRotEnv(t)
	t0 := *env.clock
	must(t)(env.rot(t, grant.RefreshToken, f1ID1))
	*env.clock = t0 + 100
	setBarrier(t, func(string) { *env.clock += 30 }) // t_res = 100, t_w = 130
	_, err := env.rot(t, grant.RefreshToken, f1ID1)
	wantPairingErr(t, err, "invalid_grant")
	if _, mint, _, _ := env.opState(t); mint != 1 || env.audits(t, "rotation_late_ignored") != 1 || env.revokedDevices(t) != 0 {
		t.Fatalf("mint %d", mint)
	}
}

// M8: confirmation requires the current snapshot to equal the op
// snapshot; a revision change on an ISSUED op closes it (binding_changed).
func TestF1S2ConfirmRefusedOnSnapshotChange(t *testing.T) {
	env, grant := newRotEnv(t)
	g1 := must(t)(env.rot(t, grant.RefreshToken, f1ID1))
	env.snapshots["instance-A"].Revision = 4
	if err := env.hb(t, g1.AccessToken); err == nil {
		t.Fatal("confirmed against a changed snapshot")
	}
	if state, _, _, why := env.opState(t); state != "CLOSED" || why != "binding_changed" || env.tokRows(t, g1) != 0 {
		t.Fatalf("%s %s", state, why)
	}
}
