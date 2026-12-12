package licensing

// Crash-safe rotation resolve: service-level tests over the synthetic
// enrolled environment (real identity store, real SQLite, synthetic keys).

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"strings"
	"testing"

	"openwises/platform/internal/nodeidentity"
)

type rrOpts struct {
	key        *ecdsa.PrivateKey
	instance   string
	rotationID string
	statement  *string // overrides the signed statement
}

func (e *enrollEnv) resolve(t *testing.T, refresh string, o rrOpts) (*identity.TokenResult, error) {
	t.Helper()
	instance := o.instance
	if instance == "" {
		instance = "instance-A"
	}
	statement := identity.RotationResolveStatement(enrollOrigin, enrollSite, instance, o.rotationID, refresh)
	if o.statement != nil {
		statement = *o.statement
	}
	proof := e.proof(t, TokenPath, proofOpts{key: o.key, access: &statement})
	return e.service.ResolveRotation(instance, identity.InstanceClientID, o.rotationID, refresh, proof, "synthetic-peer")
}

func rrEnv(t *testing.T) *enrollEnv {
	t.Helper()
	env := newEnrollEnv(t, enrollEnvOpts{})
	if err := env.store.InitRotationSchema(); err != nil {
		t.Fatal(err)
	}
	return env
}

// Crash before the refresh reached the center: the old refresh is
// still unused; resolve rotates it and the new pair works.
func TestRotationResolveNotCommitted(t *testing.T) {
	env := rrEnv(t)
	_, grant := env.connected(t)
	env.heartbeat(t, grant, nil)
	*env.clock += 290
	result, err := env.resolve(t, grant.RefreshToken, rrOpts{})
	if err != nil {
		t.Fatal(err)
	}
	if result.RefreshToken == grant.RefreshToken || result.AccessToken == grant.AccessToken {
		t.Fatal("resolve must mint a new pair")
	}
	if env.auditCount(t, "rotation_resolved") != 1 || env.revokedDevices(t) != 0 {
		t.Fatal("audit / revocation")
	}
	if n := env.queryInt(t, "SELECT count(*) FROM instance_identity_tokens WHERE kind='refresh' AND used_at IS NULL"); n != 1 {
		t.Fatalf("unused refresh tokens %d", n)
	}
	*env.clock++
	env.heartbeat(t, result, nil)
	*env.clock += 280
	if _, err := env.service.Refresh(result.RefreshToken, identity.InstanceClientID,
		env.proof(t, TokenPath, proofOpts{}), "synthetic-peer"); err != nil {
		t.Fatalf("resolved refresh rotates normally: %v", err)
	}
}

// Crash after the center committed (response lost or never persisted):
// the old refresh is used, its successor never was. Resolve retires the
// lost pair and mints a new one; nothing is revoked.
func TestRotationResolveCommittedLost(t *testing.T) {
	env, old, lost := srBrokenChainLost(t)
	result, err := env.resolve(t, old.RefreshToken, rrOpts{})
	if err != nil {
		t.Fatal(err)
	}
	if env.revokedDevices(t) != 0 {
		t.Fatal("resolve must not revoke")
	}
	if n := env.queryInt(t, "SELECT count(*) FROM instance_identity_tokens WHERE kind='access' AND expires_at>?", *env.clock); n != 1 {
		t.Fatalf("only the resolved access may be live, got %d", n)
	}
	*env.clock++
	if err := env.hb(t, lost.AccessToken); err == nil {
		t.Fatal("the lost access must be expired")
	}
	*env.clock++
	env.heartbeat(t, result, nil)
}

// A resolve whose own response was lost: the same request (same chain
// point) succeeds again. Once the device used the resolved chain, the
// old copy is stale: refused, audited, nothing revoked or changed.
func TestRotationResolveRetryThenStale(t *testing.T) {
	env, old, _ := srBrokenChainLost(t)
	if _, err := env.resolve(t, old.RefreshToken, rrOpts{}); err != nil {
		t.Fatal(err)
	}
	*env.clock += 5
	second, err := env.resolve(t, old.RefreshToken, rrOpts{})
	if err != nil {
		t.Fatalf("retry of the same resolve: %v", err)
	}
	*env.clock++
	env.heartbeat(t, second, nil)
	*env.clock += 280
	if _, err := env.service.Refresh(second.RefreshToken, identity.InstanceClientID,
		env.proof(t, TokenPath, proofOpts{}), "synthetic-peer"); err != nil {
		t.Fatal(err)
	}
	before := env.dumpTables(t, "instance_identity_tokens")
	*env.clock++
	_, err = env.resolve(t, old.RefreshToken, rrOpts{})
	wantPairingErr(t, err, "rotation_stale")
	if env.revokedDevices(t) != 0 || env.auditCount(t, "rotation_resolve_refused") != 1 {
		t.Fatal("stale copy: refused and audited, never revoked")
	}
	if got := env.dumpTables(t, "instance_identity_tokens"); got != before {
		t.Fatal("stale refusal must change nothing")
	}
}

// Self-recovery needs the exact heartbeat watermark (a lost heartbeat
// response breaks it); resolve does not.
func TestRotationResolveIgnoresWatermark(t *testing.T) {
	env, old, _ := srBrokenChainLost(t)
	stale := int64(0)
	_, _, err := env.selfRecover(t, srOpts{sequence: &stale})
	wantPairingErr(t, err, "recovery_state_mismatch")
	*env.clock++
	if _, err := env.resolve(t, old.RefreshToken, rrOpts{}); err != nil {
		t.Fatal(err)
	}
}

// rotation_reconcile mode: the op is ISSUED with a generation the agent
// never stored; resolve closes the op and its retry still works.
func TestRotationResolveReconcileOp(t *testing.T) {
	env := rrEnv(t)
	_, grant := env.connected(t)
	env.heartbeat(t, grant, nil)
	*env.clock += 290
	rotationID := strings.Repeat("r", 43)
	if _, err := env.service.RefreshOp(grant.RefreshToken, identity.InstanceClientID, rotationID,
		env.proof(t, TokenPath, proofOpts{}), "synthetic-peer"); err != nil {
		t.Fatal(err)
	}
	*env.clock += 200 // past the agent's 90 s window
	if _, err := env.resolve(t, grant.RefreshToken, rrOpts{rotationID: rotationID}); err != nil {
		t.Fatal(err)
	}
	if n := env.queryInt(t, "SELECT count(*) FROM instance_rotation_ops WHERE state='CLOSED' AND closed_reason='rotation_resolved'"); n != 1 {
		t.Fatalf("closed ops %d", n)
	}
	*env.clock++
	again, err := env.resolve(t, grant.RefreshToken, rrOpts{rotationID: rotationID})
	if err != nil {
		t.Fatalf("retry: %v", err)
	}
	*env.clock++
	env.heartbeat(t, again, nil)
}

// Interrupted code exchange (phase exchanging): no refresh to present;
// the activated device's first pair was never used.
func TestRotationResolveInterruptedExchange(t *testing.T) {
	env := rrEnv(t)
	issued := env.confirm(t, env.begin(t, "instance-A", nil))
	_ = env.exchange(t, issued) // response lost
	*env.clock += 30
	result, err := env.resolve(t, "", rrOpts{})
	if err != nil {
		t.Fatal(err)
	}
	*env.clock++
	env.heartbeat(t, result, nil)
	*env.clock += 280
	if _, err := env.service.Refresh(result.RefreshToken, identity.InstanceClientID,
		env.proof(t, TokenPath, proofOpts{}), "synthetic-peer"); err != nil {
		t.Fatal(err)
	}
	*env.clock++
	_, err = env.resolve(t, "", rrOpts{})
	wantPairingErr(t, err, "rotation_stale")
}

// Foreign key: invalid_grant, nothing written, nothing audited.
func TestRotationResolveForeignKey(t *testing.T) {
	env, old, _ := srBrokenChainLost(t)
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	before := env.dumpTables(t, "instance_identity_tokens")
	_, err = env.resolve(t, old.RefreshToken, rrOpts{key: other})
	wantPairingErr(t, err, "invalid_grant")
	if got := env.dumpTables(t, "instance_identity_tokens"); got != before {
		t.Fatal("foreign key changed tokens")
	}
	if env.auditCount(t, "rotation_resolve_refused") != 0 || env.revokedDevices(t) != 0 {
		t.Fatal("foreign key must not be attributed")
	}
}

// Revoked device: device_revoked (the owner path).
func TestRotationResolveRevokedDevice(t *testing.T) {
	env, old, _ := srBrokenChainLost(t)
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
	_, err = env.resolve(t, old.RefreshToken, rrOpts{})
	wantPairingErr(t, err, "device_revoked")
}

// The signature binds the chain point: a proof over another refresh
// token is not accepted for this body.
func TestRotationResolveStatementBound(t *testing.T) {
	env, old, lost := srBrokenChainLost(t)
	other := identity.RotationResolveStatement(enrollOrigin, enrollSite, "instance-A", "", lost.RefreshToken)
	if _, err := env.resolve(t, old.RefreshToken, rrOpts{statement: &other}); err == nil {
		t.Fatal("a proof over another chain point must fail")
	}
	if env.auditCount(t, "rotation_resolved") != 0 {
		t.Fatal("minted on a mismatched proof")
	}
}

// Unknown refresh token for the right key: stale, nothing changes.
func TestRotationResolveUnknownRefresh(t *testing.T) {
	env, _, _ := srBrokenChainLost(t)
	_, err := env.resolve(t, "wi_rt_"+strings.Repeat("x", 43), rrOpts{})
	wantPairingErr(t, err, "rotation_stale")
	if env.revokedDevices(t) != 0 {
		t.Fatal("revoked")
	}
}

// Rate limit: RotationResolveMax per window per instance and key.
func TestRotationResolveRateLimit(t *testing.T) {
	env, old, _ := srBrokenChainLost(t)
	for i := int64(0); i < identity.RotationResolveMax; i++ {
		*env.clock++
		if _, err := env.resolve(t, old.RefreshToken, rrOpts{}); err != nil {
			t.Fatalf("attempt %d: %v", i, err)
		}
	}
	*env.clock++
	_, err := env.resolve(t, old.RefreshToken, rrOpts{})
	wantPairingErr(t, err, "slow_down")
}
