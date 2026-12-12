package configchannel_test

// go-centre-108: a gate/test plan (our CI seat, node-local user on a
// dollar plan) is left out of the 100% sum once marked with
// manualseats.plan_gate; pct_over lists what holds the used percent.

import (
	"context"
	"testing"

	"openwises/platform/internal/nodeconfig"
)

func TestManualSeatsOperatorPlanGate(t *testing.T) {
	e := newOpEnv(t, 4)
	db := e.f.a.DB()
	if _, err := db.Exec(`INSERT INTO node_upstream_state(instance_id,ref,family,tier,status,until,h5_used,week_used,week_reset,changed_at,updated) VALUES('manual-node','aaaaaaaaaaaa','claude','max_20x','ok',0,-1,-1,0,0,?)`, e.now); err != nil {
		t.Fatal(err)
	}
	// The CI gate plan: dollars, 5h only, half the 5h capacity; one node-local user.
	ref, _, err := e.node.AdminSavePlan("manual-node", nodeconfig.Plan{Name: "CI 测试", AICategory: "Claude", Seats: 1, Currency: "USD", Period: "month",
		Limits: nodeconfig.Limits{"claude": {H5: 40_000_000}}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`UPDATE node_plans SET plan_id=7 WHERE ref=?`, ref); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO instance_seat_reports VALUES('manual-node','{"used":1,"cap":0,"verified":false,"plans":{"7":1}}',?)`, e.now); err != nil {
		t.Fatal(err)
	}
	out, err := e.pctShare("bob@example.com", "Claude 80%", map[string]any{"claude": 80})
	if err != nil || out["error"] != "pct_over" || out["window"] != "5h" || out["used_pct"] != "50" {
		t.Fatalf("before gate: %v %v", out, err)
	}
	held, _ := out["held_by"].([]any)
	if len(held) != 1 || held[0].(map[string]any)["plan_name"] != "CI 测试" {
		t.Fatalf("held_by %v", out["held_by"])
	}
	gate := func(on string, actor string) (map[string]any, error) {
		return e.tr.Request(context.Background(), "manualseats.plan_gate", map[string]any{"instance_id": "manual-node", "offer": "7", "gate": on}, actor)
	}
	if _, err := gate("on", "separate-admin"); err == nil {
		t.Fatal("plan_gate for a non-operator actor")
	}
	if g, err := gate("on", e.op); err != nil || g["ok"] != true || g["plan_name"] != "CI 测试" {
		t.Fatalf("gate on: %v %v", g, err)
	}
	if out, err := e.pctShare("bob@example.com", "Claude 80%", map[string]any{"claude": 80}); err != nil || out["seat"] == nil {
		t.Fatalf("after gate: %v %v", out, err)
	}
	// By the plan ref (np_…, as held_by shows it), also given as offer.
	for _, p := range []map[string]any{{"ref": ref}, {"offer": ref}} {
		p["instance_id"], p["gate"] = "manual-node", "on"
		if g, err := e.tr.Request(context.Background(), "manualseats.plan_gate", p, e.op); err != nil || g["ok"] != true || g["ref"] != ref {
			t.Fatalf("gate by ref %v: %v %v", p, g, err)
		}
	}
	if g, err := e.tr.Request(context.Background(), "manualseats.plan_gate", map[string]any{"instance_id": "manual-node", "ref": "np_0000000000000000", "gate": "on"}, e.op); err != nil || g["error"] != "plan_not_found" {
		t.Fatalf("unknown ref: %v %v", g, err)
	}
	if g, err := gate("off", e.op); err != nil || g["ok"] != true {
		t.Fatalf("gate off: %v %v", g, err)
	}
	if out, err := e.pctShare("carol@example.com", "Claude 20%", map[string]any{"claude": 20}); err != nil || out["error"] != "pct_over" {
		t.Fatalf("gate off counts again: %v %v", out, err)
	}
}
