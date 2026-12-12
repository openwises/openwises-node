package licensing

// Issue #31: AuthFailure is told only about credential refusals whose
// DPoP key is the registered key of that very instance.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"testing"

	"openwises/platform/internal/identity"
)

func TestAuthFailureAttributedToRegisteredKeyOnly(t *testing.T) {
	env := newEnrollEnv(t, enrollEnvOpts{})
	type call struct{ instance, code string }
	var calls []call
	env.service.AuthFailure = func(instanceID, code string) { calls = append(calls, call{instanceID, code}) }
	_, grant := env.connected(t)
	env.heartbeat(t, grant, nil)
	if len(calls) != 0 {
		t.Fatalf("success reported as failure: %v", calls)
	}
	// Expired access token, registered key: attributable.
	*env.clock += 300
	_, err := env.service.Heartbeat(grant.AccessToken,
		env.proof(t, HeartbeatPath, proofOpts{access: &grant.AccessToken}),
		heartbeatPayload(map[string]any{"last_sequence": 1}), "synthetic-peer")
	wantPairingErr(t, err, "invalid_token")
	if len(calls) != 1 || calls[0] != (call{"instance-A", "invalid_token"}) {
		t.Fatalf("expired heartbeat: %v", calls)
	}
	// The same key naming another instance id: not that instance's key.
	_, err = env.service.Heartbeat(grant.AccessToken,
		env.proof(t, HeartbeatPath, proofOpts{access: &grant.AccessToken}),
		heartbeatPayload(map[string]any{"instance_id": "instance-B"}), "synthetic-peer")
	if err == nil || len(calls) != 1 {
		t.Fatalf("foreign instance id raised an alert: %v %v", err, calls)
	}
	// A key that is not registered for any instance: never counted.
	badKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	_, err = env.service.Heartbeat(grant.AccessToken,
		env.proof(t, HeartbeatPath, proofOpts{key: badKey, access: &grant.AccessToken}),
		heartbeatPayload(nil), "synthetic-peer")
	if err == nil || len(calls) != 1 {
		t.Fatalf("unregistered key raised an alert: %v %v", err, calls)
	}
	_, err = env.service.Refresh(grant.RefreshToken+"x", identity.InstanceClientID,
		env.proof(t, TokenPath, proofOpts{key: badKey}), "synthetic-peer")
	if err == nil || len(calls) != 1 {
		t.Fatalf("unregistered key refresh raised an alert: %v %v", err, calls)
	}
	// Refused refresh signed by the registered key: attributable.
	current, err := env.service.Refresh(grant.RefreshToken, identity.InstanceClientID,
		env.proof(t, TokenPath, proofOpts{}), "synthetic-peer")
	if err != nil {
		t.Fatal(err)
	}
	_, err = env.service.Refresh(grant.RefreshToken, identity.InstanceClientID,
		env.proof(t, TokenPath, proofOpts{}), "synthetic-peer")
	wantPairingErr(t, err, "invalid_grant")
	if len(calls) != 2 || calls[1] != (call{"instance-A", "invalid_grant"}) {
		t.Fatalf("replayed refresh: %v", calls)
	}
	_ = current
}
