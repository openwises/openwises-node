package hub

// reattach.go — -16 one node per machine: a reinstall that the centre
// reattached to its original node (nodeinstall ExchangeInstall: the
// owner's own install code, same machine) asks for a fresh bind of an
// instance that is already registered. ReattachFor confirms that bind as
// a device replacement — the recovery transaction, for an owner the
// caller has established (hubroutes autoConfirm after nodeinstall
// ReattachOwner). Like a recovery it replaces the node's current
// (active) device and revokes it; a device revoked by someone else is
// never brought back. The registration, the standing network consent
// (carryNetworkConsent) and everything keyed by the instance stay.

import "openwises/platform/internal/identity"

// ReattachFor replaces the device of owner's registered instance with
// the one of the pending bind request requestID.
func (r *InstanceRecovery) ReattachFor(owner, requestID string) (*identity.IssueResult, error) {
	if err := r.Service.Gate(); err != nil {
		return nil, err
	}
	if owner == "" || !identity.CanonicalUUID(requestID) {
		return nil, pairing("invalid_request", 400)
	}
	return r.confirm(owner, requestID)
}
