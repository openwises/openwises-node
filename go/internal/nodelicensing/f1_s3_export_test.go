package licensing

// #26 F1 S3: test-only export of the synthetic enrolled environment with
// an injected device key (so a real agent credential record can hold the
// same key) and the S2 writer barrier, for f1_s3_assembly_test.go.

import (
	"crypto/ecdsa"
	"testing"

	"openwises/platform/internal/nodeidentity"
)

type F1S3Env struct {
	Service *InstanceService
	Grant   *identity.TokenResult
	Origin  string
	SiteID  string
	Binding Binding
	Now     func() int64
	Set     func(int64)
	Count   func(t *testing.T, query string, args ...any) int64
	Digest  func(t *testing.T, value string) string
	Exec    func(t *testing.T, query string, args ...any)
}

func NewF1S3Env(t *testing.T, key *ecdsa.PrivateKey) *F1S3Env {
	t.Helper()
	env := newEnrollEnv(t, enrollEnvOpts{deviceKey: key})
	if err := env.store.InitRotationSchema(); err != nil {
		t.Fatal(err)
	}
	_, grant := env.connected(t)
	return &F1S3Env{
		Service: env.service, Grant: grant, Origin: enrollOrigin, SiteID: enrollSite,
		Binding: Binding{OwnerID: enrollOwner, OrderID: "order-A", LicenseID: "license-A", InstanceID: "instance-A"},
		Now:     func() int64 { return *env.clock },
		Set:     func(v int64) { *env.clock = v },
		Count:   env.queryInt, Digest: env.dg,
		Exec: func(t *testing.T, query string, args ...any) {
			t.Helper()
			raw, err := env.factory()
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = raw.Close() }()
			if _, err := raw.Exec(query, args...); err != nil {
				t.Fatal(err)
			}
		},
	}
}

// SetF1RotationBarrier installs the S2 writer barrier for this test only.
func SetF1RotationBarrier(t *testing.T, fn func(string)) { setBarrier(t, fn) }
