package hubroutes

// reattach.go — -16: the bind of a node the install-config exchange
// reattached (nodeinstall ExchangeInstall) finds the instance already
// registered (licensing ConfirmFor: instance_already_bound). When the
// exchange happened within nodeinstall.ReattachWindow with the bound
// owner's own code, the bind replaces the node's device instead (hub
// InstanceRecovery.ReattachFor): same instance, same #.

import (
	"errors"

	"openwises/platform/internal/identity"
)

// reattachBind retries a refused confirmation as a reattach when that
// is what the refusal and the exchange say; otherwise it returns cause.
func (rt *Runtime) reattachBind(owner, instanceID, requestID string, cause error) (*identity.IssueResult, error) {
	var pe *identity.PairingError
	if !errors.As(cause, &pe) || pe.Code != "instance_already_bound" || rt.Install == nil {
		return nil, cause
	}
	if o, ok := rt.Install.ReattachOwner(instanceID); !ok || o != owner {
		return nil, cause
	}
	reattach := rt.reattachFor
	if reattach == nil {
		if rt.Recovery == nil {
			return nil, cause
		}
		reattach = rt.Recovery.ReattachFor
	}
	return reattach(owner, requestID)
}
