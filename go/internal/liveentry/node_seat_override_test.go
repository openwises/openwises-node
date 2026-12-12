package liveentry

import (
	"context"
	"testing"
)

// -14b nodeadmin.seat_override: set / clear through nodeconfig, audited
// as the admin plane; detail shows the limit and the override.
func TestNodeSeatOverrideOp(t *testing.T) {
	a := nodeSeatAccounts(t)
	n := nodeAdmin{accounts: a, hub: func() *HubAssembly { return nil }}
	ctx := context.Background()
	op := func(limit, note string) map[string]any {
		t.Helper()
		r, err := n.Perform(ctx, "seat_override", map[string]any{"instance_id": "inst-1", "limit": limit, "note": note}, "root")
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	if _, err := n.Perform(ctx, "seat_override", map[string]any{"instance_id": "inst-1", "limit": "4"}, "root"); err == nil {
		t.Fatal("no note field accepted")
	}
	if r := op("401", "x"); r["state"] != "invalid_limit" {
		t.Fatalf("401 %v", r)
	}
	if r := op("abc", "x"); r["state"] != "invalid_limit" {
		t.Fatalf("abc %v", r)
	}
	if r := op("6", " "); r["state"] != "note_required" {
		t.Fatalf("no note %v", r)
	}
	if r := op("6", "pilot"); r["state"] != "set" || r["claude_limit"] != int64(6) {
		t.Fatalf("set %v", r)
	}
	d, _ := n.Perform(ctx, "detail", map[string]any{"instance_id": "inst-1"}, "root")
	if d["claude_limit"] != int64(6) || d["claude_override"].(map[string]any)["note"] != "pilot" {
		t.Fatalf("detail %v", d)
	}
	if r := op("", "done"); r["state"] != "cleared" {
		t.Fatalf("clear %v", r)
	}
	if r := op("", "again"); r["state"] != "not_set" {
		t.Fatalf("clear again %v", r)
	}
	var c int
	_ = a.DB().QueryRow(`SELECT count(*) FROM auth_audit WHERE actor='admin-plane:root' AND action LIKE 'node.seat_override%inst-1%'`).Scan(&c)
	if c != 2 {
		t.Fatalf("audit %d", c)
	}
}
