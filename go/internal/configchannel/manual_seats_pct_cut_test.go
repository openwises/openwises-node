package configchannel_test

// go-centre-110: a percent change never cuts a seat below what it already
// used in this window (pct_below_used unless force); on a no_h5 node the
// 5-hour percent is dropped (the node's 5-hour share follows the week).

import (
	"context"
	"testing"

	"openwises/platform/internal/nodeconfig"
)

func TestManualSeatsOperatorPctBelowUsedAndNoH5(t *testing.T) {
	e := newOpEnv(t, 4)
	db := e.f.a.DB()
	if _, err := db.Exec(`INSERT INTO node_upstream_state(instance_id,ref,family,tier,status,until,h5_used,week_used,week_reset,changed_at,updated) VALUES('manual-node','aaaaaaaaaaaa','claude','max_5x','ok',0,-1,-1,0,0,?)`, e.now); err != nil {
		t.Fatal(err)
	}
	a, err := e.pctShare("bob@example.com", "Claude 80%", map[string]any{"claude": 80})
	if err != nil || a["seat"] == nil {
		t.Fatalf("80: %v %v", a, err)
	}
	seat := a["seat"].(string)
	// The seat used 90% of its weekly allowance (= 72% of the capacity).
	if _, err := db.Exec(`INSERT INTO node_seat_usage(seat_ref,instance_id,usage,updated) VALUES(?,?,?,?)`, seat, "manual-node", `{"claude":{"h5":10,"week":90}}`, e.now); err != nil {
		t.Fatal(err)
	}
	out := e.setPct(t, map[string]any{"seat": seat, "limits_pct": map[string]any{"claude": 50}})
	if out["error"] != "pct_below_used" || out["window"] != "week" || out["used_pct"] != "72" {
		t.Fatalf("cut below used: %v", out)
	}
	if out := e.setPct(t, map[string]any{"seat": seat, "limits_pct": map[string]any{"claude": 75}}); out["ok"] != true {
		t.Fatalf("above used: %v", out)
	}
	if out := e.setPct(t, map[string]any{"seat": seat, "limits_pct": map[string]any{"claude": 50}, "force": true}); out["ok"] != true {
		t.Fatalf("force: %v", out)
	}
	// no_h5 node: the 5-hour percent is not stored.
	if err := e.node.SetNodePolicy(context.Background(), "manual-node", nodeconfig.NodePolicy{NoH5Limit: true, Note: "test"}, "test"); err != nil {
		t.Fatal(err)
	}
	if out := e.setPct(t, map[string]any{"seat": seat, "limits_pct": map[string]any{"claude": 60}}); out["ok"] != true {
		t.Fatalf("no_h5 set: %v", out)
	}
	p := e.planOf(t, "Claude 80%")
	if got := e.node.PlanPct("manual-node")[p.Ref]["claude"]; got.H5 != 0 || got.Week != 60 {
		t.Fatalf("no_h5 stored %+v", got)
	}
	b, err := e.pctShare("carol@example.com", "Claude 30%", map[string]any{"all": 30})
	if err != nil || b["seat"] == nil {
		t.Fatalf("no_h5 share: %v %v", b, err)
	}
	if got := e.node.PlanPct("manual-node")[e.planOf(t, "Claude 30%").Ref]["claude"]; got.H5 != 0 || got.Week != 30 {
		t.Fatalf("no_h5 share stored %+v", got)
	}
}

func TestManualSeatsOperatorSetUSD(t *testing.T) {
	e := newOpEnv(t, 4)
	if _, err := e.f.a.DB().Exec(`INSERT INTO node_upstream_state(instance_id,ref,family,tier,status,until,h5_used,week_used,week_reset,changed_at,updated) VALUES('manual-node','aaaaaaaaaaaa','claude','max_5x','ok',0,-1,-1,0,0,?)`, e.now); err != nil {
		t.Fatal(err)
	}
	a, err := e.pctShare("bob@example.com", "Claude 80%", map[string]any{"claude": 80})
	if err != nil || a["seat"] == nil {
		t.Fatalf("80: %v %v", a, err)
	}
	seat := a["seat"].(string)
	out, err := e.tr.Request(context.Background(), "manualseats.set_usd", map[string]any{"seat": seat, "limits": map[string]any{"claude": map[string]any{"week": 1040000000}}}, e.op)
	if err != nil || out["ok"] != true {
		t.Fatalf("set_usd: %v %v", out, err)
	}
	p := e.planOf(t, "Claude 80%")
	if p.Limits["claude"].Week != 1040000000 || len(e.node.PlanPct("manual-node")[p.Ref]) != 0 {
		t.Fatalf("after set_usd %+v %v", p.Limits, e.node.PlanPct("manual-node")[p.Ref])
	}
	if out, err := e.tr.Request(context.Background(), "manualseats.set_usd", map[string]any{"seat": seat, "limits": map[string]any{"codex": map[string]any{"week": 1}}}, e.op); err != nil || out["ok"] == true {
		t.Fatalf("codex on claude plan: %v %v", out, err)
	}
	if _, err := e.tr.Request(context.Background(), "manualseats.set_usd", map[string]any{"seat": seat, "limits": map[string]any{"claude": map[string]any{"week": 1}}}, "separate-admin"); err == nil {
		t.Fatal("set_usd for a non-operator actor")
	}
}
