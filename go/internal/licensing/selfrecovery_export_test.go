package licensing

// #26 self-recovery: test-only export of the synthetic enrolled
// environment in the broken-chain state, for the external assembly tests
// (package licensing_test) that drive the real hubroutes handler.

import (
	"crypto/ecdsa"
	"testing"

	"openwises/platform/internal/identity"
)

type SelfRecoveryEnv struct {
	Service *InstanceService
	// Grant is the pair the instance holds; Lost is the pair whose
	// refresh response never arrived (the broken chain). Lost is nil
	// when the environment was built connected only.
	Grant, Lost *identity.TokenResult
	Origin      string
	SiteID      string
	Binding     Binding
	Now         func() int64
	Set         func(int64)
	Count       func(t *testing.T, query string, args ...any) int64
	Watermark   func(t *testing.T) (int64, string)
	// Proof builds a token-endpoint DPoP proof by key (nil: the device
	// key) with ath over athInput (nil: none) and the given nonce (nil:
	// a fresh valid one; "": none valid, forcing the nonce challenge).
	Proof func(t *testing.T, key *ecdsa.PrivateKey, athInput, nonce *string) string
	// Heartbeat runs one real heartbeat with access at the next second.
	Heartbeat func(t *testing.T, access string) error
	// RevokeDevice revokes the registered device (owner revocation).
	RevokeDevice func(t *testing.T)
}

// NewSelfRecoveryEnv builds an enrolled, heartbeating instance-A. With
// broken it also consumes the refresh as a lost response (the incident
// shape); key, when set, is the device key.
func NewSelfRecoveryEnv(t *testing.T, key *ecdsa.PrivateKey, broken bool) *SelfRecoveryEnv {
	t.Helper()
	env := newEnrollEnv(t, enrollEnvOpts{deviceKey: key})
	if err := env.store.InitRotationSchema(); err != nil {
		t.Fatal(err)
	}
	env.snapshots["instance-A"].EntitlementEnd = enrollNow + 30*86400
	out := &SelfRecoveryEnv{
		Service: env.service, Origin: enrollOrigin, SiteID: enrollSite,
		Binding: Binding{OwnerID: enrollOwner, OrderID: "order-A", LicenseID: "license-A", InstanceID: "instance-A"},
		Now:     func() int64 { return *env.clock },
		Set:     func(v int64) { *env.clock = v },
		Count:   env.queryInt, Watermark: env.srWatermark,
		Proof: func(t *testing.T, key *ecdsa.PrivateKey, athInput, nonce *string) string {
			return env.proof(t, TokenPath, proofOpts{key: key, access: athInput, nonce: nonce})
		},
		Heartbeat: func(t *testing.T, access string) error { return env.hb(t, access) },
		RevokeDevice: func(t *testing.T) {
			t.Helper()
			raw, err := env.factory()
			if err != nil {
				t.Fatal(err)
			}
			var deviceID string
			err = raw.QueryRow("SELECT device_id FROM instance_registrations WHERE instance_id='instance-A'").Scan(&deviceID)
			_ = raw.Close()
			if err != nil {
				t.Fatal(err)
			}
			if err := env.store.RevokeOwner(deviceID, enrollOwner); err != nil {
				t.Fatal(err)
			}
		},
	}
	if broken {
		_, out.Grant, out.Lost = srBrokenChainLostOn(t, env)
	} else {
		_, out.Grant = env.connected(t)
	}
	return out
}
