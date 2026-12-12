package liveentry

import (
	"context"
	"testing"
)

// An operator (channel actor "operator-…") never sends step_up_at: the
// key with any value is refused, the five other keys reach the customer
// service as portal.ViaOperator; an admin still needs all six.
func TestTransferOpsOperatorPayload(t *testing.T) {
	a := nodeSeatAccounts(t)
	n := nodeAdmin{accounts: a, hub: func() *HubAssembly { return nil }}
	ctx := context.Background()
	const op = "operator-claude: smoke transfer pair"
	base := func() map[string]any {
		return map[string]any{"instance_id": "inst-1", "to_uid": "uid-2", "reason": "merge", "move_seats": false, "allow_suspended": false}
	}
	for _, name := range []string{"transfer_preview", "transfer", "transfer_ask"} {
		for _, v := range []any{a.Now(), float64(0), int64(0), "x", nil} {
			p := base()
			p["step_up_at"] = v
			out, ok, err := n.transferOp(ctx, name, p, op)
			if !ok || err != nil || out["state"] != "refused" || out["refusal"] != "step_up_not_allowed_for_operator" {
				t.Fatalf("%s operator step_up_at=%v: %v %v %v", name, v, out, ok, err)
			}
		}
		// Five keys: accepted, refused by the (off) switch like any request.
		out, ok, err := n.transferOp(ctx, name, base(), op)
		if !ok || err != nil || out["refusal"] != "transfer_disabled" {
			t.Fatalf("%s operator: %v %v %v", name, out, ok, err)
		}
		p := base()
		p["extra"] = true
		if _, ok, err := n.transferOp(ctx, name, p, op); !ok || err == nil {
			t.Fatalf("%s operator extra key: %v %v", name, ok, err)
		}
		// The admin path is unchanged: step_up_at is required.
		if _, ok, err := n.transferOp(ctx, name, base(), "admin-1"); !ok || err == nil {
			t.Fatalf("%s admin without step_up_at: %v %v", name, ok, err)
		}
	}
}
