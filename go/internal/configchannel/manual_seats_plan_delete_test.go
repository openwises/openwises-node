package configchannel_test

// go-centre-104 (Kris 12-11): ow-adminop manualseats.plan_delete deletes a
// node plan by offer id through the admin console's plan delete (the
// owner's DeletePlan path), refused with plan_in_use while an active or
// pending seat or subscription uses it; audited as "operator:<name>".

import (
	"context"
	"strconv"
	"strings"
	"testing"

	"openwises/platform/internal/nodeconfig"
)

func (e *opEnv) savePlan(t *testing.T, name string, offer int64) string {
	t.Helper()
	ref, _, err := e.node.AdminSavePlan("manual-node", nodeconfig.Plan{Name: name, AICategory: "Claude", Seats: 1, Currency: "USD", Period: "month"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.f.a.DB().Exec(`UPDATE node_plans SET plan_id=? WHERE ref=?`, offer, ref); err != nil {
		t.Fatal(err)
	}
	return ref
}

func (e *opEnv) planDelete(offer string, actor string) (map[string]any, error) {
	return e.tr.Request(context.Background(), "manualseats.plan_delete", map[string]any{"instance_id": "manual-node", "offer": offer}, actor)
}

func planRows(t *testing.T, e *opEnv, ref string) int {
	var n int
	if err := e.f.a.DB().QueryRow(`SELECT count(*) FROM node_plans WHERE ref=?`, ref).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestManualSeatsOperatorPlanDelete(t *testing.T) {
	e := newOpEnv(t, 2)
	unused := e.savePlan(t, "Unused", 7)
	used := e.savePlan(t, "Used", 2)
	if out, err := e.grant("bob@example.com"); err != nil || out["seat"] == nil {
		t.Fatalf("grant: %v %v", out, err)
	}
	// Not an operator, or no reason: refused.
	if _, err := e.planDelete("7", "separate-admin"); err == nil {
		t.Fatal("plan_delete for a non-operator actor")
	}
	if _, err := e.planDelete("7", "operator-claude"); err == nil {
		t.Fatal("plan_delete without a reason")
	}
	// In use: refused, nothing deleted.
	out, err := e.planDelete("2", e.op)
	if err != nil || out["error"] != nodeconfig.ErrPlanInUse.Code || out["use_platform"] != "1" || planRows(t, e, used) != 1 {
		t.Fatalf("in-use plan: %v %v", out, err)
	}
	// Unknown offer.
	if out, err := e.planDelete("99", e.op); err != nil || out["error"] != nodeconfig.ErrNoPlan.Code {
		t.Fatalf("unknown offer: %v %v", out, err)
	}
	// Unused: deleted and audited.
	out, err = e.planDelete("7", e.op)
	if err != nil || out["ok"] != true || out["ref"] != unused || planRows(t, e, unused) != 0 {
		t.Fatalf("delete: %v %v", out, err)
	}
	var n int
	if err := e.f.a.DB().QueryRow(`SELECT count(*) FROM auth_audit WHERE actor LIKE 'operator:coordinator-claude: Kris order test' AND action=?`,
		"manualseats.plan_delete:manual-node:"+unused).Scan(&n); err != nil || n != 1 {
		t.Fatalf("audit %d %v", n, err)
	}
}

func TestManualSeatsOperatorPlanDeletePendingShare(t *testing.T) {
	e := newOpEnv(t, 2)
	payload := map[string]any{"instance_id": "manual-node", "email": "bob@example.com", "share_name": "Claude 30%", "share_ai": "claude",
		"limits": map[string]any{"claude": map[string]any{"h5": 180000000, "week": 180000000}}, "legacy_usd": true, "months": 1}
	if out, err := e.tr.Request(context.Background(), "manualseats.share_grant", payload, e.op); err != nil || out["status"] != "pending" {
		t.Fatalf("share_grant: %v %v", out, err)
	}
	// The node published the plan as offer 9, the pending seat still waits.
	var ref string
	if err := e.f.a.DB().QueryRow(`SELECT ref FROM node_plans WHERE name='Claude 30%'`).Scan(&ref); err != nil {
		t.Fatal(err)
	}
	if _, err := e.f.a.DB().Exec(`UPDATE node_plans SET plan_id=9 WHERE ref=?`, ref); err != nil {
		t.Fatal(err)
	}
	out, err := e.planDelete(strconv.Itoa(9), e.op)
	if err != nil || out["error"] != nodeconfig.ErrPlanInUse.Code || out["use_pending"] != "1" || planRows(t, e, ref) != 1 {
		t.Fatalf("pending share deleted: %v %v", out, err)
	}
	if !strings.HasPrefix(e.op, "operator-") {
		t.Fatal(e.op)
	}
}
