package configchannel_test

import (
	"context"
	"testing"
)

// go-centre-111: capacity_pin sets the real capacity; percent follows it.
func TestManualSeatsOperatorCapacityPin(t *testing.T) {
	e := newOpEnv(t, 4)
	if _, err := e.f.a.DB().Exec(`INSERT INTO node_upstream_state(instance_id,ref,family,tier,status,until,h5_used,week_used,week_reset,changed_at,updated) VALUES('manual-node','aaaaaaaaaaaa','claude','max_5x','ok',0,-1,41,0,0,?)`, e.now); err != nil {
		t.Fatal(err)
	}
	req := func(op string, p map[string]any, actor string) (map[string]any, error) {
		return e.tr.Request(context.Background(), "manualseats."+op, p, actor)
	}
	if _, err := req("capacity_pin", map[string]any{"instance_id": "manual-node", "ai": "claude", "week": "1300"}, "separate-admin"); err == nil {
		t.Fatal("pin for a non-operator")
	}
	out, err := req("capacity_pin", map[string]any{"instance_id": "manual-node", "ai": "claude", "week": "1300"}, e.op)
	if err != nil || out["capacity"] == nil {
		t.Fatalf("pin: %v %v", out, err)
	}
	c := out["capacity"].(map[string]any)["claude"].(map[string]any)
	if c["in_force"].(map[string]any)["week"] != "1300" || c["tier"].(map[string]any)["week"] != "300" {
		t.Fatalf("capacity %v", c)
	}
	a, err := e.pctShare("bob@example.com", "Claude 80%", map[string]any{"claude": 80})
	if err != nil || a["seat"] == nil {
		t.Fatalf("80: %v %v", a, err)
	}
	if p := e.planOf(t, "Claude 80%"); p.Limits["claude"].Week != 1040000000 {
		t.Fatalf("80%% of the pin: %+v", p.Limits)
	}
	// go-centre-112 (F2): the seat used 50% of USD 1040 = 520; a pin of
	// 600 gives it 480 -> refused unless force; 700 (560) is fine.
	if _, err := e.f.a.DB().Exec(`INSERT INTO node_seat_usage(seat_ref,instance_id,usage,updated) VALUES(?,?,?,?)`, a["seat"], "manual-node", `{"claude":{"h5":0,"week":50}}`, e.now); err != nil {
		t.Fatal(err)
	}
	if out, err := req("capacity_pin", map[string]any{"instance_id": "manual-node", "ai": "claude", "week": "600"}, e.op); err != nil || out["error"] != "pct_below_used" || out["seat"] != a["seat"] {
		t.Fatalf("cut: %v %v", out, err)
	}
	if out, err := req("capacity_pin", map[string]any{"instance_id": "manual-node", "ai": "claude", "week": "0"}, e.op); err != nil || out["error"] != "pct_below_used" {
		t.Fatalf("clear cut: %v %v", out, err)
	}
	// pins read: the seat with its set_usd payload
	pins, err := e.tr.Request(context.Background(), "manualseats.pins", map[string]any{}, e.op)
	if err != nil || len(pins["pinned"].([]any)) != 1 {
		t.Fatalf("pins: %v %v", pins, err)
	}
	if out, err := req("capacity_pin", map[string]any{"instance_id": "manual-node", "ai": "claude", "week": "700"}, e.op); err != nil || out["error"] != nil {
		t.Fatalf("700: %v %v", out, err)
	}
	if out, err := e.tr.Request(context.Background(), "manualseats.capacity_pin", map[string]any{"instance_id": "manual-node", "ai": "claude", "week": "600", "force": true}, e.op); err != nil || out["error"] != nil {
		t.Fatalf("force: %v %v", out, err)
	}
	if out, err := req("capacity_pin", map[string]any{"instance_id": "manual-node", "ai": "gpt", "week": "1"}, e.op); err != nil || out["error"] == nil {
		t.Fatalf("bad ai: %v %v", out, err)
	}
	if out, err := req("capacity", map[string]any{"instance_id": "manual-node"}, e.op); err != nil || out["capacity"] == nil {
		t.Fatalf("read: %v %v", out, err)
	}
}
