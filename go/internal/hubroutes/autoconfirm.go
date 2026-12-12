package hubroutes

// autoconfirm.go — centre-side 「自动确认」 of a node's bind request
// (-14b, nodeconfig/autoconfirm.go). The hook runs in the enroll route
// right after licensing Begin has stored the pending request: that is
// the moment the node asks for its confirmation, and the request lives
// only identity.CodeTTL (180 s), so nothing waits for a later pass. The
// confirmation itself is licensing ConfirmFor — the approve step the
// owner's 「确认绑定」 POST runs after its session check — followed by
// approved, the same finishing step as that POST (handoff for the
// polling agent, the default-ticked listing consent).

import (
	"context"
	"errors"
	"log"

	"openwises/platform/internal/identity"
)

// approved finishes a confirmed bind: the result goes to the handoff the
// agent polls, and network (the ticked 「接入网络并公开展示」) records
// the listing consent. It reports whether the consent was recorded.
func (rt *Runtime) approved(requestID, instanceID, owner string, result *identity.IssueResult, network bool) (bool, error) {
	if rt.Handoff == nil || result == nil {
		return false, errors.New("hubroutes: no handoff")
	}
	if err := rt.Handoff.SaveApproved(requestID, map[string]any{
		"code": result.Code, "device_id": result.DeviceID, "state": result.State,
	}); err != nil {
		return false, err
	}
	if !network || owner == "" {
		return false, nil
	}
	store := rt.Service.Store
	if err := store.WithConn(func(c *identity.Conn) error {
		_, e := c.Exec(`INSERT INTO instance_network_consent_pending(instance_id,owner_id,created) VALUES(?,?,?)
 ON CONFLICT(instance_id) DO UPDATE SET owner_id=excluded.owner_id,created=excluded.created`, instanceID, owner, store.Now())
		return e
	}); err != nil {
		return false, nil
	}
	return true, nil
}

// autoConfirm confirms the just-created request requestID of instanceID
// when it comes from the bound account's own install code (nodeconfig
// AutoConfirmOwner; also binds left pending earlier, on their next
// check-in) or the owner answered 「是我的」 in the bind-ask mail
// (BindApproved). Any other bind is asked by e-mail once (RecordBindAsk);
// there is no confirm step on the node card. It reports whether it
// confirmed.
func (rt *Runtime) autoConfirm(instanceID, requestID string) bool {
	nc := rt.NodeConfig
	if nc == nil || rt.Service == nil || (rt.Handoff == nil && rt.finish == nil) {
		return false
	}
	owner, ok := nc.AutoConfirmOwner(instanceID)
	asked := false
	if !ok {
		owner, asked = nc.BindApproved(instanceID)
		if !asked {
			if bound := nc.BoundOwner(instanceID); bound != "" {
				if _, err := nc.RecordBindAsk(context.Background(), bound, instanceID, requestID); err != nil {
					log.Printf("hubroutes: bind ask not recorded")
				}
			}
			return false
		}
	}
	confirm := rt.Service.ConfirmFor
	if rt.confirmFor != nil {
		confirm = rt.confirmFor
	}
	result, err := confirm(owner, requestID)
	if err != nil {
		// -16: a reinstall reattached to this node by the owner's own code
		// binds again as a device replacement (reattach.go).
		result, err = rt.reattachBind(owner, instanceID, requestID, err)
	}
	if err != nil {
		var pe *identity.PairingError
		code := "error"
		if errors.As(err, &pe) {
			code = pe.Code
		}
		log.Printf("hubroutes: autoconfirm not applied: %s", code)
		return false
	}
	// The node is bound now: audit and queue the owner's e-mail first,
	// so a failed handoff below is still reported (an approved ask was
	// audited when it was answered and needs no second mail).
	if !asked {
		if err := nc.RecordAutoConfirmed(context.Background(), owner, instanceID, requestID); err != nil {
			log.Printf("hubroutes: autoconfirm not logged")
		}
	}
	finish := rt.approved
	if rt.finish != nil {
		finish = rt.finish
	}
	// Automatic networking is the default (-16) unless the owner switched
	// it off for this node or the platform suspended it.
	network := rt.Install == nil || rt.Install.AutoNetworkAllowed(instanceID)
	if _, err := finish(requestID, instanceID, owner, result, network); err != nil {
		log.Printf("hubroutes: autoconfirm handoff not saved")
	}
	return true
}
