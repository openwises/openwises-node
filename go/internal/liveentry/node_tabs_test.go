package liveentry

import (
	"context"
	"testing"
)

func TestNodeAdminTabsAndCheckUpdate(t *testing.T) {
	a := nodeSeatAccounts(t)
	n := nodeAdmin{accounts: a, hub: func() *HubAssembly { return nil }}
	ctx := context.Background()
	for _, tab := range []string{"release", "seats", "delivery", "alerts", "revenue", "audit"} {
		r, err := n.Perform(ctx, "tab", map[string]any{"instance_id": "inst-1", "tab": tab}, "actor")
		if err != nil || r["tab"] != tab || r["instance_id"] != "inst-1" {
			t.Fatalf("tab %s: %v %v", tab, r, err)
		}
	}
	r, _ := n.Perform(ctx, "tab", map[string]any{"instance_id": "inst-1", "tab": "seats"}, "actor")
	seats, _ := r["data"].(map[string]any)["seats"].([]any)
	if len(seats) != 1 || seats[0].(map[string]any)["buyer"] != "owner@example.invalid" {
		t.Fatalf("seats tab: %v", r)
	}
	if _, err := n.Perform(ctx, "tab", map[string]any{"instance_id": "inst-1", "tab": "nope"}, "actor"); err == nil {
		t.Fatal("unknown tab accepted")
	}
	if _, err := n.Perform(ctx, "tab", map[string]any{"instance_id": "inst-1", "tab": "audit", "x": 1}, "actor"); err == nil {
		t.Fatal("extra key accepted")
	}
	c, err := n.Perform(ctx, "check_update", map[string]any{"instance_id": "inst-1"}, "actor")
	if err != nil || c["state"] != "queued_unsupported" {
		t.Fatalf("check_update: %v %v", c, err)
	}
	var at int64
	if err := a.DB().QueryRow(`SELECT requested_at FROM node_update_checks WHERE instance_id='inst-1'`).Scan(&at); err != nil || at == 0 {
		t.Fatalf("request not stored: %d %v", at, err)
	}
	if _, err := a.DB().Exec(`INSERT INTO node_caps(instance_id,caps,updated) VALUES('inst-1','update_check',1)`); err != nil {
		t.Fatal(err)
	}
	if c, _ := n.Perform(ctx, "check_update", map[string]any{"instance_id": "inst-1"}, "actor"); c["state"] != "requested" {
		t.Fatalf("capable node: %v", c)
	}
	d, err := n.Perform(ctx, "detail", map[string]any{"instance_id": "inst-1"}, "actor")
	if uc, _ := d["update_check"].(map[string]any); err != nil || uc["supported"] != true || uc["requested_at"].(int64) == 0 {
		t.Fatalf("detail update_check: %v %v", d["update_check"], err)
	}
	r, _ = n.Perform(ctx, "tab", map[string]any{"instance_id": "inst-1", "tab": "audit"}, "actor")
	if list, _ := r["data"].(map[string]any)["audit"].([]any); len(list) < 2 {
		t.Fatalf("audit tab misses check_update: %v", r)
	}
}
