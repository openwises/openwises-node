package liveentry

// node_transfer.go — customer side of the admin node transfer and the
// bulk 「给节点主人发消息」 (2026-11-27). The work is done by
// portal.Accounts.TransferNode / SendOwnerMessage; this file only checks
// the payload shape and answers plain maps:
//
//	transfer_preview  {instance_id, to_uid, reason, move_seats, allow_suspended}
//	transfer          same; runs it (registry row through Registry.Reassign)
//	owner_message_preview {ids}
//	owner_message     {ids, subject, body}
//	transfer_setting  {} -> {enabled, rebind_alerts}; transfer_setting_save {enabled}
//	                  (portal.NodeTransferSetting, off by default)
//	                  {instance_id} -> {enabled, node_open}: 「转移节点」 shown
//	                  for this node (switch on or its owner has the
//	                  node_transfer test override, portal.NodeTransferOpenFor)
//	transfer_ask      same as transfer; asks the old owner by mail
//	                  (portal.AskNodeTransferConfirm) instead
//
// transfer_preview / transfer / transfer_ask carry step_up_at, the
// administrator's last step-up; the customer service refuses an admin
// transfer without a fresh one (step_up_required).
//
// A platform operator (ow-adminop: the channel actor starts with
// adminop.Prefix "operator-") sends the same keys WITHOUT step_up_at;
// a step_up_at key of any value (0 too) is refused with
// step_up_not_allowed_for_operator. The customer service then skips the
// step-up only for a test pair on a test node (portal.ViaOperator).

import (
	"context"
	"strings"

	"openwises/platform/internal/adminop"

	"openwises/platform/internal/adminpages"
	"openwises/platform/internal/portal"
)

func transferAnswer(c portal.NodeTransferCheck) map[string]any {
	state := "ok"
	if c.Refusal != "" {
		state = "refused"
	}
	if c.TransferID != "" {
		state = "transferred"
	}
	if c.ConfirmID != "" {
		state = "asked"
	}
	return map[string]any{"instance_id": c.InstanceID, "state": state, "refusal": c.Refusal, "transfer_id": c.TransferID, "rebind_id": c.RebindID,
		"from_uid": c.FromUID, "from_email": c.FromEmail, "to_uid": c.ToUID, "to_email": c.ToEmail, "name": c.Name,
		"node_no": c.NodeNo, "seats": c.Seats, "buyers": c.Buyers, "plans": c.Plans, "unpaid": c.Unpaid, "suspended": c.Suspended}
}

func ownerMessageAnswer(p portal.OwnerMessagePlan) map[string]any {
	state := "ok"
	if p.Refusal != "" {
		state = "refused"
	}
	if p.ID != "" {
		state = "queued"
	}
	return map[string]any{"state": state, "refusal": p.Refusal, "id": p.ID, "nodes": p.Nodes, "recipients": p.Recipients,
		"no_mail": p.NoMail, "unknown": p.Unknown, "sent_hour": p.SentLastHour, "sent_day": p.SentLastDay,
		"max_recipients": int64(portal.OwnerMessageMaxRecipients), "per_hour": int64(portal.OwnerMessagesPerHour), "per_day": int64(portal.OwnerMessagesPerDay)}
}

// transferOp serves the four operations (ok=false: not one of them).
func (n nodeAdmin) transferOp(ctx context.Context, op string, payload map[string]any, actor string) (map[string]any, bool, error) {
	switch op {
	case "transfer_setting", "transfer_setting_save":
		if actor == "" {
			return nil, true, nodeAdminInvalid()
		}
		if op == "transfer_setting_save" {
			on, ok := payload["enabled"].(bool)
			if len(payload) != 1 || !ok {
				return nil, true, nodeAdminInvalid()
			}
			if err := n.accounts.SetNodeTransferEnabled(on, actor); err != nil {
				return nil, true, adminpages.RuntimeErr("Node management unavailable")
			}
		} else if id, has := payload["instance_id"]; has {
			iid, ok := id.(string)
			if len(payload) != 1 || !ok || !validInstanceID(iid) {
				return nil, true, nodeAdminInvalid()
			}
			return map[string]any{"enabled": n.accounts.NodeTransferEnabled(), "node_open": n.accounts.NodeTransferOpenFor(ctx, iid)}, true, nil
		} else if len(payload) != 0 {
			return nil, true, nodeAdminInvalid()
		}
		alerts := []any{}
		list, err := n.accounts.OwnerRebindAlerts(ctx)
		if err != nil {
			return nil, true, adminpages.RuntimeErr("Node management unavailable")
		}
		for _, a := range list {
			alerts = append(alerts, map[string]any{"rebind_id": a.ID, "instance_id": a.InstanceID, "state": a.State, "code": a.Code, "at": a.At})
		}
		return map[string]any{"enabled": n.accounts.NodeTransferEnabled(), "rebind_alerts": alerts}, true, nil
	case "transfer_preview", "transfer", "transfer_ask":
		id, ok1 := payload["instance_id"].(string)
		to, ok2 := payload["to_uid"].(string)
		reason, ok3 := payload["reason"].(string)
		move, ok4 := payload["move_seats"].(bool)
		allow, ok5 := payload["allow_suspended"].(bool)
		operator := strings.HasPrefix(actor, adminop.Prefix)
		var stepUp int64
		ok6, keys := true, 6
		if operator {
			if _, has := payload["step_up_at"]; has {
				return transferAnswer(portal.NodeTransferCheck{InstanceID: id, ToUID: to, Refusal: "step_up_not_allowed_for_operator"}), true, nil
			}
			keys = 5
		} else {
			stepUp, ok6 = payloadInt64(payload["step_up_at"])
		}
		if len(payload) != keys || !ok1 || !ok2 || !ok3 || !ok4 || !ok5 || !ok6 || stepUp < 0 || !validInstanceID(id) || !adminpages.ValidCustomerAccountUID(to) ||
			len(reason) > 1200 || actor == "" {
			return nil, true, nodeAdminInvalid()
		}
		req := portal.NodeTransferRequest{InstanceID: id, ToUID: to, Reason: reason, Actor: actor, MoveSeats: move, AllowSuspended: allow, StepUpAt: stepUp, Via: portal.ViaAdmin}
		if operator {
			req.Via = portal.ViaOperator
		}
		if op == "transfer_ask" {
			c, err := n.accounts.AskNodeTransferConfirm(ctx, req)
			if err != nil {
				return nil, true, adminpages.RuntimeErr("Node management unavailable")
			}
			return transferAnswer(c), true, nil
		}
		if op == "transfer_preview" {
			c, err := n.accounts.NodeTransferPreview(ctx, req)
			if err != nil {
				return nil, true, adminpages.RuntimeErr("Node management unavailable")
			}
			return transferAnswer(c), true, nil
		}
		var reassign portal.RegistryReassign
		if h := n.hub(); h != nil && h.Registry != nil {
			reassign = h.Registry.Reassign
		}
		c, err := n.accounts.TransferNode(ctx, req, reassign)
		if err != nil {
			return nil, true, adminpages.RuntimeErr("Node management unavailable")
		}
		return transferAnswer(c), true, nil
	case "owner_message_preview", "owner_message":
		raw, ok := payload["ids"].([]any)
		want := 1
		if op == "owner_message" {
			want = 3
		}
		if !ok || len(payload) != want || len(raw) > portal.OwnerMessageMaxNodes+1 || actor == "" {
			return nil, true, nodeAdminInvalid()
		}
		ids := make([]string, 0, len(raw))
		for _, v := range raw {
			s, ok := v.(string)
			if !ok || !validInstanceID(s) {
				return nil, true, nodeAdminInvalid()
			}
			ids = append(ids, s)
		}
		if op == "owner_message_preview" {
			p, err := n.accounts.OwnerMessagePreview(ctx, ids, actor)
			if err != nil {
				return nil, true, adminpages.RuntimeErr("Node management unavailable")
			}
			return ownerMessageAnswer(p), true, nil
		}
		subject, ok1 := payload["subject"].(string)
		body, ok2 := payload["body"].(string)
		if !ok1 || !ok2 || len(subject) > 1000 || len(body) > 32000 {
			return nil, true, nodeAdminInvalid()
		}
		p, err := n.accounts.SendOwnerMessage(ctx, ids, subject, body, actor)
		if err != nil {
			return nil, true, adminpages.RuntimeErr("Node management unavailable")
		}
		return ownerMessageAnswer(p), true, nil
	}
	return nil, false, nil
}
