package licensing

import (
	"openwises/platform/internal/nodeidentity"
)

// Hub seams (Go cutover round 3): exports the hub composition needs from
// InstanceService / Authority internals. Python counterparts:
// enrollment.InstanceService.snapshot / .proof (default grant kind) and
// authority.Authority.install used inside a caller transaction.

// Snapshot loads the authority snapshot for an instance inside the
// caller's connection (Python InstanceService.snapshot).
func (s *InstanceService) Snapshot(c *identity.Conn, instanceID string, now int64, requireActive bool) (*AuthoritySnapshot, error) {
	return s.snapshot(c, instanceID, now, requireActive)
}

// Proof verifies a raw DPoP proof for the instance resource surface
// (Python InstanceService.proof with its default kind).
func (s *InstanceService) Proof(rawProof, path string, access *string, peer string) (*identity.Proof, error) {
	return s.proof(rawProof, path, access, "resource", peer)
}

// InstallApprovedOn installs an approved snapshot inside the caller's
// identity connection (Python Authority.install within the caller's
// transaction in instance_lifecycle.PaidEntitlementSync).
func (a *Authority) InstallApprovedOn(c *identity.Conn, snapshot *AuthoritySnapshot, expectedRevision *int64) error {
	return a.install(c, snapshot, expectedRevision)
}

// ProofAs verifies a raw DPoP proof with an explicit grant kind
// (Python InstanceService.proof(raw, path, kind=kind); the
// authorization handoff poll uses kind "authorize").
func (s *InstanceService) ProofAs(rawProof, path string, access *string, kind, peer string) (*identity.Proof, error) {
	return s.proof(rawProof, path, access, kind, peer)
}
