package liveentry

import (
	"context"
	"testing"

	"openwises/platform/internal/nodeconfig"
)

// c92a nodeadmin.plan_*: list / save (percent per agent) / archive, every
// write audited; archive needs a fresh step-up.
func TestNodeAdminPlanOps(t *testing.T) {
	a := nodeSeatAccounts(t)
	db := a.DB()
	nc := &nodeconfig.Service{DB: db, Now: a.Now}
	if err := nc.Initialize(); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`CREATE TABLE IF NOT EXISTS license_authority_bindings(instance_id TEXT PRIMARY KEY,owner_id TEXT,order_id TEXT,license_id TEXT,revision INTEGER,entitlement_end INTEGER,status TEXT)`,
		`INSERT INTO license_authority_bindings VALUES('inst-1','owner-1','o','l',1,1900086400,'active')`,
		`INSERT INTO node_locations(instance_id,city_id,actor,updated) VALUES('inst-1','vn-hanoi','t',1)`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(q, err)
		}
	}
	n := nodeAdmin{accounts: a, hub: func() *HubAssembly { return nil }}
	ctx := context.Background()
	pct := map[string]any{}
	for _, f := range nodeconfig.Families {
		pct[f] = map[string]any{"h5": float64(20), "week": float64(10)}
	}
	r, err := n.Perform(ctx, "plan_save", map[string]any{"instance_id": "inst-1", "ref": "", "name": "Admin", "ai_category": "Claude", "seats": float64(1),
		"price_minor": float64(0), "currency": "USD", "period": "month", "enabled": false, "max_seats_total": float64(0), "pct": pct, "reason": "kris"}, "op1")
	if err != nil || r["state"] != "saved" || r["ref"] == "" {
		t.Fatalf("save: %v %v", r, err)
	}
	ref := r["ref"].(string)
	l, err := n.Perform(ctx, "plan_list", map[string]any{"instance_id": "inst-1"}, "op1")
	if err != nil || len(l["plans"].([]any)) != 1 || len(l["families"].([]any)) != len(nodeconfig.Families) {
		t.Fatalf("list: %v %v", l, err)
	}
	if r, _ := n.Perform(ctx, "plan_archive", map[string]any{"instance_id": "inst-1", "ref": ref, "reason": "x", "step_up_at": float64(0)}, "op1"); r["state"] != "step_up_required" {
		t.Fatalf("archive without step-up: %v", r)
	}
	if r, err := n.Perform(ctx, "plan_archive", map[string]any{"instance_id": "inst-1", "ref": ref, "reason": "x", "step_up_at": float64(a.Now())}, "op1"); err != nil || r["state"] != "archived" {
		t.Fatalf("archive: %v %v", r, err)
	}
	var audits int
	_ = db.QueryRow(`SELECT count(*) FROM auth_audit WHERE action IN ('nodeadmin.plan_save:inst-1:'||?,'nodeadmin.plan_archive:inst-1:'||?)`, ref, ref).Scan(&audits)
	if audits != 2 {
		t.Fatalf("audits %d", audits)
	}
}
