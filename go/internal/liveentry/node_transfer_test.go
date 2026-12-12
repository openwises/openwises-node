package liveentry

import (
	"context"
	"testing"
)

// The transfer operations need step_up_at; with the switch off (the
// default) every one of them is refused before anything changes, and
// the settings answer carries the rebind alert list.
func TestTransferOpsPayloadAndFlagOff(t *testing.T) {
	a := nodeSeatAccounts(t)
	n := nodeAdmin{accounts: a, hub: func() *HubAssembly { return nil }}
	ctx := context.Background()
	base := map[string]any{"instance_id": "inst-1", "to_uid": "uid-2", "reason": "merge", "move_seats": false, "allow_suspended": false}
	for _, op := range []string{"transfer_preview", "transfer", "transfer_ask"} {
		if _, ok, err := n.transferOp(ctx, op, base, "admin-1"); !ok || err == nil {
			t.Fatalf("%s without step_up_at: %v %v", op, ok, err)
		}
		p := map[string]any{"step_up_at": a.Now()}
		for k, v := range base {
			p[k] = v
		}
		out, ok, err := n.transferOp(ctx, op, p, "admin-1")
		if !ok || err != nil || out["state"] != "refused" || out["refusal"] != "transfer_disabled" {
			t.Fatalf("%s while off: %v %v %v", op, out, ok, err)
		}
	}
	out, ok, err := n.transferOp(ctx, "transfer_setting", map[string]any{}, "admin-1")
	if !ok || err != nil || out["enabled"] != false {
		t.Fatalf("setting %v %v", out, err)
	}
	if _, has := out["rebind_alerts"].([]any); !has {
		t.Fatalf("no alert list: %v", out)
	}
}

// transfer_setting with an instance_id answers node_open for that node
// (switch off, owner without the override: false); bad payloads refused.
func TestTransferSettingNodeOpen(t *testing.T) {
	a := nodeSeatAccounts(t)
	n := nodeAdmin{accounts: a, hub: func() *HubAssembly { return nil }}
	ctx := context.Background()
	out, ok, err := n.transferOp(ctx, "transfer_setting", map[string]any{"instance_id": "inst-1"}, "admin-1")
	if !ok || err != nil || out["enabled"] != false || out["node_open"] != false {
		t.Fatalf("node_open %v %v", out, err)
	}
	for _, p := range []map[string]any{{"instance_id": 7}, {"instance_id": "inst-1", "x": 1}, {"instance_id": ""}} {
		if _, ok, err := n.transferOp(ctx, "transfer_setting", p, "admin-1"); !ok || err == nil {
			t.Fatalf("bad payload %v accepted", p)
		}
	}
}
