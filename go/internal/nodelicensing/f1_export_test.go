package licensing

// #26 F1 S2: exports for the external assembly test (f1_assembly_test.go,
// package licensing_test), which needs a real enrolled grant from the
// synthetic enrollEnv. Test build only.

import (
	"testing"

	"openwises/platform/internal/nodeidentity"
)

// F1AssemblyEnv is a synthetic enrolled instance with the private
// rotation schema initialised through the explicit entry.
type F1AssemblyEnv struct {
	Service *InstanceService
	Grant   *identity.TokenResult
	Proof   func(t *testing.T, path string) string
	Count   func(t *testing.T, query string, args ...any) int64
	Digest  func(t *testing.T, value string) string
}

func NewF1AssemblyEnv(t *testing.T) *F1AssemblyEnv {
	t.Helper()
	env, grant := newRotEnv(t)
	return &F1AssemblyEnv{
		Service: env.service, Grant: grant,
		Proof:  func(t *testing.T, path string) string { return env.proof(t, path, proofOpts{}) },
		Count:  env.queryInt,
		Digest: env.dg,
	}
}
