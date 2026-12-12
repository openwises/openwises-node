package licensing

// #26 self-recovery: service-level tests over the synthetic enrolled
// environment (real identity store, real SQLite, synthetic keys).

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"database/sql"
	"errors"
	"strings"
	"testing"

	"openwises/platform/internal/legacybrand"
	"openwises/platform/internal/nodeidentity"
)

// srWatermark is the center's heartbeat watermark for instance-A.
func (e *enrollEnv) srWatermark(t *testing.T) (int64, string) {
	t.Helper()
	raw, err := e.factory()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = raw.Close() }()
	var seq int64
	var receipt sql.NullString
	if err := raw.QueryRow("SELECT sequence,last_receipt_id FROM instance_registrations WHERE instance_id='instance-A'").Scan(&seq, &receipt); err != nil {
		t.Fatal(err)
	}
	return seq, receipt.String
}

type srOpts struct {
	key       *ecdsa.PrivateKey
	instance  string
	sequence  *int64
	receipt   *string
	statement *string // overrides the signed statement (mismatch tests)
	rawProof  string  // replays a recorded proof
}

// selfRecover sends one self-recovery for the current watermark (or the
// overrides) and returns the result and the proof used.
func (e *enrollEnv) selfRecover(t *testing.T, o srOpts) (*identity.TokenResult, string, error) {
	t.Helper()
	seq, receipt := e.srWatermark(t)
	if o.sequence != nil {
		seq = *o.sequence
	}
	if o.receipt != nil {
		receipt = *o.receipt
	}
	instance := o.instance
	if instance == "" {
		instance = "instance-A"
	}
	statement := identity.SelfRecoveryStatement(enrollOrigin, enrollSite, instance, seq, receipt)
	if o.statement != nil {
		statement = *o.statement
	}
	proof := o.rawProof
	if proof == "" {
		proof = e.proof(t, TokenPath, proofOpts{key: o.key, access: &statement})
	}
	result, err := e.service.SelfRecover(instance, identity.InstanceClientID, seq, receipt, proof, "synthetic-peer")
	return result, proof, err
}

func (e *enrollEnv) auditCount(t *testing.T, kind string) int64 {
	t.Helper()
	return e.queryInt(t, "SELECT count(*) FROM synthetic_audit WHERE kind=?", kind)
}

// brokenChain is the incident shape: a connected, heartbeating instance
// whose refresh was consumed at the center while the agent never stored
// the new pair (it still holds grant, now useless).
func srBrokenChain(t *testing.T) (*enrollEnv, *identity.TokenResult) {
	env, grant, _ := srBrokenChainLost(t)
	return env, grant
}

// srBrokenChainLost also returns the pair whose response was lost.
func srBrokenChainLost(t *testing.T) (*enrollEnv, *identity.TokenResult, *identity.TokenResult) {
	t.Helper()
	env := newEnrollEnv(t, enrollEnvOpts{})
	if err := env.store.InitRotationSchema(); err != nil {
		t.Fatal(err)
	}
	return srBrokenChainLostOn(t, env)
}

func srBrokenChainLostOn(t *testing.T, env *enrollEnv) (*enrollEnv, *identity.TokenResult, *identity.TokenResult) {
	t.Helper()
	_, grant := env.connected(t)
	env.heartbeat(t, grant, nil)
	*env.clock += 10
	env.heartbeat(t, grant, nil)
	*env.clock += 280
	lost, err := env.service.Refresh(grant.RefreshToken, identity.InstanceClientID,
		env.proof(t, TokenPath, proofOpts{}), "synthetic-peer")
	if err != nil {
		t.Fatal(err)
	}
	*env.clock += 30
	return env, grant, lost
}

func TestSelfRecoverySuccessRetiresChainAndHeartbeats(t *testing.T) {
	env, old := srBrokenChain(t)
	// The pair minted by the lost refresh response is also retired.
	lostAccess := env.queryInt(t, "SELECT count(*) FROM instance_identity_tokens WHERE kind='access' AND expires_at>?", *env.clock)
	if lostAccess != 1 {
		t.Fatalf("want the lost generation's live access, got %d", lostAccess)
	}
	devicesBefore := env.dumpTables(t, "instance_registrations")
	result, _, err := env.selfRecover(t, srOpts{})
	if err != nil {
		t.Fatal(err)
	}
	if result.Subject != enrollOwner || result.TokenType != "DPoP" || len(result.Scope) != 1 ||
		result.AccessToken == old.AccessToken || result.RefreshToken == old.RefreshToken {
		t.Fatalf("unexpected grant %+v", result)
	}
	if env.auditCount(t, "self_recovered") != 1 {
		t.Fatal("instance.self_recovered audit row missing")
	}
	if got := env.dumpTables(t, "instance_registrations"); got != devicesBefore {
		t.Fatalf("registration changed:\n%s\n%s", devicesBefore, got)
	}
	if env.queryInt(t, "SELECT count(*) FROM instance_identity_devices") != 1 ||
		env.queryInt(t, "SELECT count(*) FROM instance_identity_devices WHERE revoked_at IS NOT NULL") != 0 {
		t.Fatal("self-recovery must keep the one registered device, unrevoked")
	}
	// Only the new pair is live.
	if n := env.queryInt(t, "SELECT count(*) FROM instance_identity_tokens WHERE kind='access' AND expires_at>?", *env.clock); n != 1 {
		t.Fatalf("live access tokens %d", n)
	}
	if n := env.queryInt(t, "SELECT count(*) FROM instance_identity_tokens WHERE kind='refresh' AND used_at IS NULL"); n != 1 {
		t.Fatalf("unused refresh tokens %d", n)
	}
	*env.clock++
	env.heartbeat(t, result, nil)
	// The new refresh rotates normally.
	*env.clock += 280
	if _, err := env.service.Refresh(result.RefreshToken, identity.InstanceClientID,
		env.proof(t, TokenPath, proofOpts{}), "synthetic-peer"); err != nil {
		t.Fatalf("recovered refresh: %v", err)
	}
}

// Replay 1: the exact self-recovery request (same proof) again.
func TestSelfRecoveryProofReplayRefused(t *testing.T) {
	env, _ := srBrokenChain(t)
	first, proof, err := env.selfRecover(t, srOpts{})
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = env.selfRecover(t, srOpts{rawProof: proof})
	wantPairingErr(t, err, "invalid_dpop_proof")
	if env.auditCount(t, "self_recovered") != 1 {
		t.Fatal("replay minted")
	}
	*env.clock++
	env.heartbeat(t, first, nil)
}

// Replay 2: an old refresh presented after self-recovery is a family
// replay: the device is revoked, and self-recovery is then refused.
func TestSelfRecoveryOldRefreshReplayRevokesFamily(t *testing.T) {
	env, _, lost := srBrokenChainLost(t)
	recovered, _, err := env.selfRecover(t, srOpts{})
	if err != nil {
		t.Fatal(err)
	}
	*env.clock++
	// The lost generation's refresh was never used before self-recovery
	// retired it; presenting it now is a replay.
	_, err = env.service.Refresh(lost.RefreshToken, identity.InstanceClientID,
		env.proof(t, TokenPath, proofOpts{}), "synthetic-peer")
	wantPairingErr(t, err, "invalid_grant")
	if env.queryInt(t, "SELECT count(*) FROM instance_identity_devices WHERE revoked_at IS NOT NULL") != 1 {
		t.Fatal("old refresh replay must revoke the device")
	}
	_, err = env.service.Heartbeat(recovered.AccessToken,
		env.proof(t, HeartbeatPath, proofOpts{access: &recovered.AccessToken}),
		heartbeatPayload(nil), "synthetic-peer")
	wantPairingErr(t, err, "device_revoked")
	*env.clock++
	_, _, err = env.selfRecover(t, srOpts{})
	wantPairingErr(t, err, "device_revoked")
}

func TestSelfRecoveryWrongKeyRefusedWithoutSideEffects(t *testing.T) {
	env, _ := srBrokenChain(t)
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	before := env.dumpTables(t, "instance_identity_devices", "instance_identity_tokens", "instance_registrations", "synthetic_audit")
	_, _, err := env.selfRecover(t, srOpts{key: other})
	wantPairingErr(t, err, "invalid_grant")
	if got := env.dumpTables(t, "instance_identity_devices", "instance_identity_tokens", "instance_registrations", "synthetic_audit"); got != before {
		t.Fatalf("wrong key changed state:\n%s\n%s", before, got)
	}
}

func TestSelfRecoveryRevokedDeviceRefused(t *testing.T) {
	env, _ := srBrokenChain(t)
	raw, err := env.factory()
	if err != nil {
		t.Fatal(err)
	}
	var deviceID string
	if err := raw.QueryRow("SELECT device_id FROM instance_registrations WHERE instance_id='instance-A'").Scan(&deviceID); err != nil {
		t.Fatal(err)
	}
	_ = raw.Close()
	if err := env.store.RevokeOwner(deviceID, enrollOwner); err != nil {
		t.Fatal(err)
	}
	*env.clock++
	_, _, err = env.selfRecover(t, srOpts{})
	wantPairingErr(t, err, "device_revoked")
	if env.auditCount(t, "self_recovered") != 0 {
		t.Fatal("revoked device recovered")
	}
}

func TestSelfRecoveryWatermarkMismatchRefused(t *testing.T) {
	env, _ := srBrokenChain(t)
	seq, receipt := env.srWatermark(t)
	if seq != 2 || receipt == "" {
		t.Fatalf("watermark %d %q", seq, receipt)
	}
	stale := seq - 1
	_, _, err := env.selfRecover(t, srOpts{sequence: &stale})
	wantPairingErr(t, err, "recovery_state_mismatch")
	*env.clock++
	other := "receipt_99999999999999999999999999999999"
	_, _, err = env.selfRecover(t, srOpts{receipt: &other})
	wantPairingErr(t, err, "recovery_state_mismatch")
	if env.auditCount(t, "self_recovery_refused") != 2 || env.auditCount(t, "self_recovered") != 0 {
		t.Fatal("mismatch must be audited and must not mint")
	}
	if env.queryInt(t, "SELECT count(*) FROM instance_identity_devices WHERE revoked_at IS NOT NULL") != 0 {
		t.Fatal("a mismatch must not revoke (owner recovery needs the unrevoked device)")
	}
}

// The statement is bound by the signature: values in the body that differ
// from the signed ones fail the proof itself.
func TestSelfRecoveryUnsignedFieldsRefused(t *testing.T) {
	env, _ := srBrokenChain(t)
	seq, receipt := env.srWatermark(t)
	forged := identity.SelfRecoveryStatement(enrollOrigin, enrollSite, "instance-A", seq+5, receipt)
	_, _, err := env.selfRecover(t, srOpts{statement: &forged})
	wantProofErr(t, err, "invalid_dpop_proof")
	// A plain token-endpoint proof (no ath) is not a self-recovery proof.
	_, err = env.service.SelfRecover("instance-A", identity.InstanceClientID, seq, receipt,
		env.proof(t, TokenPath, proofOpts{}), "synthetic-peer")
	wantProofErr(t, err, "invalid_dpop_proof")
	// And a self-recovery proof is not a refresh proof.
	statement := identity.SelfRecoveryStatement(enrollOrigin, enrollSite, "instance-A", seq, receipt)
	_, err = env.service.Refresh("wi_rt_"+strings.Repeat("a", 43), identity.InstanceClientID,
		env.proof(t, TokenPath, proofOpts{access: &statement}), "synthetic-peer")
	wantProofErr(t, err, "invalid_dpop_proof")
}

func TestSelfRecoveryRateLimited(t *testing.T) {
	env, _ := srBrokenChain(t)
	env.snapshots["instance-A"].EntitlementEnd = enrollNow + 30*86400
	for i := 0; i < int(identity.SelfRecoveryMax); i++ {
		if _, _, err := env.selfRecover(t, srOpts{}); err != nil {
			t.Fatalf("attempt %d: %v", i+1, err)
		}
		*env.clock++
	}
	_, _, err := env.selfRecover(t, srOpts{})
	wantPairingErr(t, err, "slow_down")
	*env.clock += identity.SelfRecoveryWindow
	if _, _, err := env.selfRecover(t, srOpts{}); err != nil {
		t.Fatalf("after the window: %v", err)
	}
}

func TestSelfRecoveryBindingAndLicenseGates(t *testing.T) {
	env, _ := srBrokenChain(t)
	snap := env.snapshots["instance-A"]
	snap.Status = "suspended"
	_, _, err := env.selfRecover(t, srOpts{})
	wantPairingErr(t, err, "license_inactive")
	snap.Status = "active"
	snap.Binding.OrderID = "order-Z"
	*env.clock++
	_, _, err = env.selfRecover(t, srOpts{})
	wantPairingErr(t, err, "binding_changed")
	if env.auditCount(t, "self_recovery_refused") != 2 || env.auditCount(t, "self_recovered") != 0 {
		t.Fatal("binding/license refusals must be audited and not mint")
	}
}

func TestSelfRecoveryRefusesUnactivatedUnknownAndShape(t *testing.T) {
	env := newEnrollEnv(t, enrollEnvOpts{})
	env.confirm(t, env.begin(t, "instance-A", nil)) // bound, never exchanged
	_, _, err := env.selfRecover(t, srOpts{})
	wantPairingErr(t, err, "invalid_grant")
	*env.clock++
	_, _, err = env.selfRecover(t, srOpts{instance: "instance-B"})
	wantPairingErr(t, err, "invalid_grant")
	_, err = env.service.SelfRecover("instance-A", legacybrand.Word+"-desktop", 0, "", "x", "synthetic-peer")
	wantPairingErr(t, err, "invalid_request")
	_, err = env.service.SelfRecover("instance-A", identity.InstanceClientID, -1, "", "x", "synthetic-peer")
	wantPairingErr(t, err, "invalid_request")
	_, err = env.service.SelfRecover("instance-A", identity.InstanceClientID, 0, "bad receipt", "x", "synthetic-peer")
	wantPairingErr(t, err, "invalid_request")
}

// An open rotation op (the F1 path) is CLOSED by self-recovery and its
// generation rows are gone; nothing of it can confirm afterwards.
func TestSelfRecoveryClosesOpenRotationOp(t *testing.T) {
	env, grant := newRotEnv(t)
	env.heartbeat(t, grant, nil)
	*env.clock += 290
	gen1, err := env.rot(t, grant.RefreshToken, "rotation_id_synthetic_000000000000000000001")
	if err != nil {
		t.Fatal(err)
	}
	*env.clock += 100
	if _, _, err := env.selfRecover(t, srOpts{}); err != nil {
		t.Fatal(err)
	}
	if env.queryInt(t, "SELECT count(*) FROM instance_rotation_ops WHERE state='CLOSED' AND closed_reason='self_recovered'") != 1 {
		t.Fatal("open op not closed by self-recovery")
	}
	*env.clock++
	err = env.hb(t, gen1.AccessToken)
	if err == nil {
		t.Fatal("a closed op generation still authorizes")
	}
	var pe *identity.PairingError
	if !errors.As(err, &pe) {
		t.Fatalf("want pairing error, got %v", err)
	}
	if env.queryInt(t, "SELECT count(*) FROM instance_identity_devices WHERE revoked_at IS NOT NULL") != 0 {
		t.Fatal("self-recovery must not revoke")
	}
}
