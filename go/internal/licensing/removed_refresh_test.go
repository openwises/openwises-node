package licensing

// Removed node on token refresh (2026-11-21, agreed with the node lane):
// a node whose owner or an administrator removed it (device revoked,
// registration deleted) gets 401 node_removed on the legacy refresh path
// (2026-12-05: the explicit removal code; device_revoked is also what an
// expired device gets, so agents no longer treat it as a removal).
// Synthetic SQLite only.

import (
	"testing"

	"openwises/platform/internal/identity"
)

func TestLegacyRefreshOfRemovedNodeIsNodeRemoved(t *testing.T) {
	env := newEnrollEnv(t, enrollEnvOpts{})
	_, grant := env.connected(t)
	raw, err := env.factory()
	if err != nil {
		t.Fatal(err)
	}
	// The same writes as nodeconfig.RemoveNode (device and registration).
	for _, q := range []string{
		`UPDATE instance_identity_devices SET revoked_at=1 WHERE id IN (SELECT device_id FROM instance_registrations WHERE instance_id='instance-A')`,
		`DELETE FROM instance_registrations WHERE instance_id='instance-A'`,
	} {
		if _, err := raw.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	_ = raw.Close()
	_, err = env.service.RefreshOp(grant.RefreshToken, identity.InstanceClientID, "",
		env.proof(t, TokenPath, proofOpts{}), "synthetic-peer")
	pe := wantPairingErr(t, err, NodeRemovedCode)
	if pe.Status != 401 {
		t.Fatalf("status %d, want 401", pe.Status)
	}
}

// A token that matches no device stays invalid_grant (nothing to say
// about a node the centre does not know).
func TestLegacyRefreshUnknownTokenStaysInvalidGrant(t *testing.T) {
	env := newEnrollEnv(t, enrollEnvOpts{})
	env.connected(t)
	_, err := env.service.RefreshOp("not-a-known-refresh-token-AAAAAAAAAAAAAAAAAAAAAA", identity.InstanceClientID, "",
		env.proof(t, TokenPath, proofOpts{}), "synthetic-peer")
	wantPairingErr(t, err, "invalid_grant")
}
