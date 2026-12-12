package configchannel_test

// go-centre-107 (Kris 12-11): the operator's share_grant takes limits_pct
// (percent of the node capacity, as the sharer's 分配席位), fixed micro-USD
// limits only with legacy_usd; set_pct changes a seat's percent in place;
// the seats in use on a node hold at most 100% per AI and window.

import (
	"context"
	"testing"

	"openwises/platform/internal/nodeconfig"
)

func (e *opEnv) pctShare(email, name string, pct any) (map[string]any, error) {
	return e.tr.Request(context.Background(), "manualseats.share_grant", map[string]any{"instance_id": "manual-node", "email": email,
		"share_name": name, "share_ai": "claude", "limits_pct": pct, "months": 1}, e.op)
}

func (e *opEnv) setPct(t *testing.T, payload map[string]any) map[string]any {
	t.Helper()
	out, err := e.tr.Request(context.Background(), "manualseats.set_pct", payload, e.op)
	if err != nil {
		t.Fatalf("set_pct: %v", err)
	}
	return out
}

func (e *opEnv) planOf(t *testing.T, name string) nodeconfig.Plan {
	t.Helper()
	st, err := e.node.Load("u_alice", "manual-node")
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range st.Plans {
		if p.Name == name {
			return p
		}
	}
	t.Fatalf("no plan %q", name)
	return nodeconfig.Plan{}
}

func TestManualSeatsOperatorPercent(t *testing.T) {
	e := newOpEnv(t, 4)
	// Capacity: one Claude Max 20x account (USD 1200 a week).
	if _, err := e.f.a.DB().Exec(`INSERT INTO node_upstream_state(instance_id,ref,family,tier,status,until,h5_used,week_used,week_reset,changed_at,updated) VALUES('manual-node','aaaaaaaaaaaa','claude','max_20x','ok',0,-1,-1,0,0,?)`, e.now); err != nil {
		t.Fatal(err)
	}
	// USD limits are retired without legacy_usd; an allowance is required.
	usd := map[string]any{"instance_id": "manual-node", "email": "bob@example.com", "share_name": "Claude X", "share_ai": "claude",
		"limits": map[string]any{"claude": map[string]any{"week": 1}}, "months": 1}
	if out, err := e.tr.Request(context.Background(), "manualseats.share_grant", usd, e.op); err != nil || out["error"] != "usd_limits_retired" {
		t.Fatalf("usd: %v %v", out, err)
	}
	delete(usd, "limits")
	if out, err := e.tr.Request(context.Background(), "manualseats.share_grant", usd, e.op); err != nil || out["error"] != "limits_pct_required" {
		t.Fatalf("none: %v %v", out, err)
	}
	if out, err := e.pctShare("bob@example.com", "Claude Y", map[string]any{"codex": 10}); err != nil || out["error"] != "share_invalid_limit" {
		t.Fatalf("codex on a claude share: %v %v", out, err)
	}
	if out, err := e.pctShare("bob@example.com", "Claude Y", map[string]any{"all": 101}); err != nil || out["error"] != "share_invalid_limit" {
		t.Fatalf("101%%: %v %v", out, err)
	}

	a, err := e.pctShare("bob@example.com", "Claude 80%", map[string]any{"all": 80})
	if err != nil || a["seat"] == nil || a["status"] != "pending" {
		t.Fatalf("80%%: %v %v", a, err)
	}
	p := e.planOf(t, "Claude 80%")
	if !p.AssignOnly() || p.Limits["claude"].Week != 960_000_000 || p.Limits["claude"].H5 != 64_000_000 {
		t.Fatalf("plan limits %+v", p)
	}
	if got := e.node.PlanPct("manual-node")[p.Ref]["claude"]; got.H5 != 80 || got.Week != 80 {
		t.Fatalf("stored pct %+v", got)
	}
	// 80 + 30 > 100: refused with what is left.
	out, err := e.pctShare("carol@example.com", "Claude 30%", map[string]any{"claude": 30})
	if err != nil || out["error"] != "pct_over" || out["left_pct"] != "20" || out["used_pct"] != "80" || out["ai"] != "claude" || out["seat"] != nil {
		t.Fatalf("over: %v %v", out, err)
	}
	b, err := e.pctShare("carol@example.com", "Claude 20%", map[string]any{"claude": map[string]any{"5h": 20, "week": "20"}})
	if err != nil || b["seat"] == nil {
		t.Fatalf("20%%: %v %v", b, err)
	}
	seatA, seatB := a["seat"].(string), b["seat"].(string)

	// set_pct: 90 does not fit next to 20; 70 does, in place.
	if out := e.setPct(t, map[string]any{"seat": seatA, "limits_pct": map[string]any{"claude": 90}}); out["error"] != "pct_over" || out["left_pct"] != "80" {
		t.Fatalf("set 90: %v", out)
	}
	if out := e.setPct(t, map[string]any{"seat": seatA, "limits_pct": map[string]any{"claude": 70}}); out["ok"] != true || out["instance_id"] != "manual-node" {
		t.Fatalf("set 70: %v", out)
	}
	if got := e.node.PlanPct("manual-node")[p.Ref]["claude"]; got.Week != 70 || e.planOf(t, "Claude 80%").Limits["claude"].Week != 840_000_000 {
		t.Fatalf("after set 70: %+v", got)
	}
	var n int
	if err := e.f.a.DB().QueryRow(`SELECT count(*) FROM seat_manual_pending WHERE state='waiting'`).Scan(&n); err != nil || n != 2 {
		t.Fatalf("seats %d %v", n, err)
	}
	if err := e.f.a.DB().QueryRow(`SELECT count(*) FROM auth_audit WHERE action LIKE 'manualseats.set_pct:manual-node:'||?||':%'`, seatA).Scan(&n); err != nil || n != 1 {
		t.Fatalf("audit %d %v", n, err)
	}
	// A batch is checked together: 30 + 70 swaps fit, 40 + 70 do not.
	if out := e.setPct(t, map[string]any{"seats": []any{
		map[string]any{"seat": seatA, "limits_pct": map[string]any{"all": 40}},
		map[string]any{"seat": seatB, "limits_pct": map[string]any{"all": 70}}}}); out["error"] != "pct_over" {
		t.Fatalf("batch over: %v", out)
	}
	if out := e.setPct(t, map[string]any{"seats": []any{
		map[string]any{"seat": seatA, "limits_pct": map[string]any{"all": 30}},
		map[string]any{"seat": seatB, "limits_pct": map[string]any{"all": 70}}}}); out["ok"] != true {
		t.Fatalf("batch: %v", out)
	}
	// Unknown seat, non-operator actor.
	if out := e.setPct(t, map[string]any{"seat": "so_00000000000000000000000000000000", "limits_pct": map[string]any{"all": 10}}); out["error"] == nil {
		t.Fatalf("unknown seat: %v", out)
	}
	if _, err := e.tr.Request(context.Background(), "manualseats.set_pct", map[string]any{"seat": seatA, "limits_pct": map[string]any{"all": 10}}, "separate-admin"); err == nil {
		t.Fatal("set_pct for a non-operator actor")
	}
}

func TestManualSeatsOperatorPercentSharedPlan(t *testing.T) {
	e := newOpEnv(t, 4)
	a, err := e.pctShare("bob@example.com", "Claude 10%", map[string]any{"all": 10})
	if err != nil || a["seat"] == nil {
		t.Fatalf("a: %v %v", a, err)
	}
	// Reusing the share name with another percent is refused; the same percent reuses it.
	if out, err := e.pctShare("carol@example.com", "Claude 10%", map[string]any{"all": 15}); err != nil || out["error"] != "share_name_taken" {
		t.Fatalf("reuse other pct: %v %v", out, err)
	}
	b, err := e.pctShare("carol@example.com", "Claude 10%", map[string]any{"all": 10})
	if err != nil || b["seat"] == nil || b["plan_reused"] != true {
		t.Fatalf("b: %v %v", b, err)
	}
	// Capacity unknown: the percent is stored and reported.
	if b["unknown"] != nil || a["unknown"] == nil {
		t.Fatalf("unknown: %v %v", a["unknown"], b["unknown"])
	}
	// Two seats on one plan: set_pct would change both.
	if out := e.setPct(t, map[string]any{"seat": a["seat"], "limits_pct": map[string]any{"all": 20}}); out["error"] != "plan_shared" || out["seats_on_plan"] != "2" {
		t.Fatalf("shared: %v", out)
	}
}
