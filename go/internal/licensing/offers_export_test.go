package licensing

// #8 offers: test-only export of a connected synthetic instance for the
// external assembly test (package licensing_test) that drives the real
// hubroutes /instance/v1/offers handler with a valid instance token.

import (
	"database/sql"
	"testing"

	"openwises/platform/internal/identity"
)

type OffersEnv struct {
	Service *InstanceService
	Grant   *identity.TokenResult
	// DB opens a fresh handle on the synthetic store database.
	DB func() (*sql.DB, error)
	// Proof builds a DPoP proof for path bound to access (nil: none).
	Proof func(t *testing.T, path string, access *string) string
}

// NewOffersEnv builds an enrolled, connected instance-A.
func NewOffersEnv(t *testing.T) *OffersEnv {
	t.Helper()
	env := newEnrollEnv(t, enrollEnvOpts{})
	env.snapshots["instance-A"].EntitlementEnd = enrollNow + 30*86400
	_, grant := env.connected(t)
	return &OffersEnv{
		Service: env.service, Grant: grant, DB: env.factory,
		Proof: func(t *testing.T, path string, access *string) string {
			return env.proof(t, path, proofOpts{access: access})
		},
	}
}
