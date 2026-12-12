package licensing

// #26 F1 S1: RefreshOp pass-through, the legacy wrapper, and the
// static safe failure of an opt-in rotation request. Synthetic SQLite
// and synthetic keys only (enrollEnv).

import (
	"strings"
	"testing"

	"openwises/platform/internal/nodeidentity"
)

const f1RotationID = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

func (e *enrollEnv) f1State(t *testing.T, refresh string) (tables, unusedRefresh, revoked, rotatedAudits int64) {
	t.Helper()
	digest, err := e.store.Digest(refresh)
	if err != nil {
		t.Fatal(err)
	}
	tables = e.queryInt(t, "SELECT count(*) FROM sqlite_master WHERE type='table' AND name LIKE 'instance_rotation_%'")
	unusedRefresh = e.queryInt(t, "SELECT count(*) FROM instance_identity_tokens WHERE digest=? AND kind='refresh' AND used_at IS NULL", digest)
	revoked = e.queryInt(t, "SELECT count(*) FROM instance_identity_devices WHERE revoked_at IS NOT NULL")
	rotatedAudits = e.queryInt(t, "SELECT count(*) FROM synthetic_audit WHERE kind IN ('rotated','replay_revoked')")
	return
}

// Opt-in without the private schema: invalid_request, nothing changes,
// no table is created, and the legacy refresh still works afterwards
// (proving the old refresh was neither consumed nor replay-revoked).
func TestF1OptInMissingSchemaFailsSafe(t *testing.T) {
	env := newEnrollEnv(t, enrollEnvOpts{})
	_, grant := env.connected(t)
	tables, unused, revoked, audits := env.f1State(t, grant.RefreshToken)
	if tables != 0 || unused != 1 || revoked != 0 || audits != 0 {
		t.Fatalf("precondition: tables %d unused %d revoked %d audits %d", tables, unused, revoked, audits)
	}
	for i := 0; i < 2; i++ {
		_, err := env.service.RefreshOp(grant.RefreshToken, identity.InstanceClientID, f1RotationID,
			env.proof(t, TokenPath, proofOpts{}), "synthetic-peer")
		wantPairingErr(t, err, "invalid_request")
		tables, unused, revoked, audits = env.f1State(t, grant.RefreshToken)
		if tables != 0 || unused != 1 || revoked != 0 || audits != 0 {
			t.Fatalf("after opt-in #%d: tables %d unused %d revoked %d audits %d (want 0/1/0/0)", i, tables, unused, revoked, audits)
		}
	}
	current, err := env.service.Refresh(grant.RefreshToken, identity.InstanceClientID,
		env.proof(t, TokenPath, proofOpts{}), "synthetic-peer")
	if err != nil || current.RefreshToken == grant.RefreshToken {
		t.Fatalf("legacy refresh after safe failure: %v", err)
	}
	if tables, _, revoked, _ = env.f1State(t, grant.RefreshToken); tables != 0 || revoked != 0 {
		t.Fatalf("legacy refresh created tables %d / revoked %d", tables, revoked)
	}
}

// A bad proof is still refused first (proof verification precedes the
// schema check), so an opt-in request cannot probe the schema unproven.
func TestF1OptInProofCheckedFirst(t *testing.T) {
	env := newEnrollEnv(t, enrollEnvOpts{})
	_, grant := env.connected(t)
	_, err := env.service.RefreshOp(grant.RefreshToken, identity.InstanceClientID, f1RotationID,
		"not-a-proof", "synthetic-peer")
	if err == nil {
		t.Fatal("garbage proof accepted")
	}
	if pe, ok := err.(*identity.PairingError); ok && pe.Code == "invalid_request" {
		t.Fatalf("schema check ran before proof verification: %v", err)
	}
}

// The explicit private init entry creates exactly the two tables, is
// idempotent, and is the only creator (Initialize does not).
func TestF1ExplicitRotationSchemaInit(t *testing.T) {
	env := newEnrollEnv(t, enrollEnvOpts{})
	if ok, err := env.store.RotationSchemaPresent(); err != nil || ok {
		t.Fatalf("present before init = %v, %v", ok, err)
	}
	if err := env.service.Initialize(); err != nil {
		t.Fatal(err)
	}
	if ok, _ := env.store.RotationSchemaPresent(); ok {
		t.Fatal("Initialize created the private rotation schema implicitly")
	}
	for i := 0; i < 2; i++ {
		if err := env.store.InitRotationSchema(); err != nil {
			t.Fatal(err)
		}
	}
	if ok, err := env.store.RotationSchemaPresent(); err != nil || !ok {
		t.Fatalf("present after init = %v, %v", ok, err)
	}
	if n := env.queryInt(t, "SELECT count(*) FROM sqlite_master WHERE type='table' AND name LIKE 'instance_rotation_%'"); n != 2 {
		t.Fatalf("rotation tables = %d, want 2", n)
	}
	if !strings.Contains(identity.RotationSchema, "mint_count INTEGER NOT NULL CHECK (mint_count BETWEEN 1 AND 3)") {
		t.Fatal("mint budget constraint missing")
	}
}

// The legacy 4-arg Refresh is RefreshOp with an empty rotation_id: the
// 4ac rotation and the 4ac replay revocation are unchanged.
func TestF1LegacyRefreshEqualsRefreshOpEmpty(t *testing.T) {
	env := newEnrollEnv(t, enrollEnvOpts{})
	_, grant := env.connected(t)
	current, err := env.service.RefreshOp(grant.RefreshToken, identity.InstanceClientID, "",
		env.proof(t, TokenPath, proofOpts{}), "synthetic-peer")
	if err != nil || current.RefreshToken == grant.RefreshToken {
		t.Fatalf("RefreshOp empty id: %v", err)
	}
	_, err = env.service.Refresh(grant.RefreshToken, identity.InstanceClientID,
		env.proof(t, TokenPath, proofOpts{}), "synthetic-peer")
	wantPairingErr(t, err, "invalid_grant")
	if n := env.queryInt(t, "SELECT count(*) FROM instance_identity_devices WHERE revoked_at IS NOT NULL"); n != 1 {
		t.Fatalf("legacy replay did not revoke: %d", n)
	}
	if n := env.queryInt(t, "SELECT count(*) FROM synthetic_audit WHERE kind='replay_revoked'"); n != 1 {
		t.Fatalf("replay_revoked audits = %d", n)
	}
}
