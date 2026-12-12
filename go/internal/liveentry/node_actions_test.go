package liveentry

import (
	"context"
	"testing"

	"openwises/platform/internal/nodeconfig"
)

// TestNodeAdminActions: label, location and sales pause are validated,
// change only the named node and are audited.
func TestNodeAdminActions(t *testing.T) {
	n, _ := nodePageFixture(t, 4)
	db := n.accounts.DB()
	for _, s := range nodeconfig.Schema {
		_, _ = db.Exec(s)
	}
	ctx := context.Background()
	do := func(op string, p map[string]any) string {
		t.Helper()
		p["instance_id"] = "inst-3"
		r, err := n.Perform(ctx, op, p, "admin-1")
		if err != nil {
			t.Fatalf("%s: %v", op, err)
		}
		return r["state"].(string)
	}
	if s := do("set_label", map[string]any{"label": "河内机房 A"}); s != "label_saved" {
		t.Fatal(s)
	}
	var label string
	if db.QueryRow(`SELECT label FROM node_admin_labels WHERE instance_id='inst-3'`).Scan(&label); label != "河内机房 A" {
		t.Fatalf("label %q", label)
	}
	if s := do("set_label", map[string]any{"label": "<script>"}); s != "invalid_label" {
		t.Fatal(s)
	}
	if s := do("set_label", map[string]any{"label": ""}); s != "label_cleared" {
		t.Fatal(s)
	}
	// -18: a city id of the list only; free text and the old fields are refused.
	for _, bad := range []map[string]any{{"country": "vn", "city": "河内", "city_en": "Hanoi"}, {"city_id": "河内"}, {"city_id": "Hanoi"}, {"city_id": "vn-atlantis"}} {
		if s := do("set_location", bad); s != "invalid_location" {
			t.Fatalf("%v: %s", bad, s)
		}
	}
	if s := do("set_location", map[string]any{"city_id": "vn-hanoi"}); s != "location_saved" {
		t.Fatal(s)
	}
	var cc, city string
	_ = db.QueryRow(`SELECT country,city FROM partner_sites WHERE domain='ows000003.example.invalid'`).Scan(&cc, &city)
	if cc != "VN" || city != "河内" {
		t.Fatalf("location %s %s", cc, city)
	}
	for _, q := range []string{`CREATE TABLE IF NOT EXISTS license_authority_bindings(instance_id TEXT PRIMARY KEY,owner_id TEXT,order_id TEXT,license_id TEXT,revision INTEGER,entitlement_end INTEGER,status TEXT)`,
		`INSERT INTO license_authority_bindings VALUES('inst-3','owner-1','o','l',1,9999999999,'active')`} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.Exec(`INSERT INTO node_plans(ref,instance_id,plan_id,name,seats,price_minor,currency,period,enabled,position,created,updated) VALUES('np_aaaaaaaaaaaaaaaa','inst-3',1,'Pro',1,2000,'usd','month',1,0,1,1)`); err != nil {
		t.Fatal(err)
	}
	if s := do("pause_sales", map[string]any{}); s != "sales_paused" {
		t.Fatal(s)
	}
	var on int
	_ = db.QueryRow(`SELECT enabled FROM node_plans WHERE instance_id='inst-3'`).Scan(&on)
	if on != 0 {
		t.Fatal("plan still on sale")
	}
	if s := do("resume_sales", map[string]any{}); s != "sales_resumed" {
		t.Fatal(s)
	}
	// -18 clear_location: a reason is required; it takes the node off sale
	// and a resume needs a city again.
	if s := do("clear_location", map[string]any{"reason": ""}); s != "reason_required" {
		t.Fatal(s)
	}
	if s := do("clear_location", map[string]any{"reason": "Mac node says 越南"}); s != "location_cleared" {
		t.Fatal(s)
	}
	_ = db.QueryRow(`SELECT country,city FROM partner_sites WHERE domain='ows000003.example.invalid'`).Scan(&cc, &city)
	_ = db.QueryRow(`SELECT enabled FROM node_plans WHERE instance_id='inst-3'`).Scan(&on)
	if cc != "ZZ" || city != "" || on != 0 {
		t.Fatalf("after clear: %s %q on=%d", cc, city, on)
	}
	if s := do("resume_sales", map[string]any{}); s != "sales_refused" {
		t.Fatalf("resume without a city: %s", s)
	}
	// -18 set_test (reason required).
	if s := do("set_test", map[string]any{"test": true, "reason": ""}); s != "reason_required" {
		t.Fatal(s)
	}
	if s := do("set_test", map[string]any{"test": true, "reason": "lab box"}); s != "test_on" {
		t.Fatal(s)
	}
	var flagged int
	_ = db.QueryRow(`SELECT count(*) FROM node_test_flags WHERE instance_id='inst-3'`).Scan(&flagged)
	if flagged != 1 {
		t.Fatal("test flag not stored")
	}
	var audits int
	_ = db.QueryRow(`SELECT count(*) FROM auth_audit WHERE actor='admin-plane:admin-1' AND action LIKE 'node.%:inst-3%'`).Scan(&audits)
	if audits != 7 {
		t.Fatalf("audits %d", audits)
	}
	// -18 location_report: the cleared node is not a mismatch (no place);
	// a listing text that names no city is.
	if _, err := db.Exec(`UPDATE partner_sites SET country='VN',city='某村',city_en='Some Village' WHERE domain='ows000003.example.invalid'`); err != nil {
		t.Fatal(err)
	}
	rep, err := n.Perform(ctx, "location_report", map[string]any{}, "admin-1")
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, r := range rep["rows"].([]any) {
		m := r.(map[string]any)
		found = found || m["instance_id"] == "inst-3" && m["city_en"] == "Some Village" && m["prefix"] == "inst-3"
	}
	if !found {
		t.Fatalf("report %v", rep)
	}
	var why string
	_ = db.QueryRow(`SELECT action FROM auth_audit WHERE action LIKE 'node.location_cleared:inst-3:%'`).Scan(&why)
	if why != "node.location_cleared:inst-3:sales_paused:Mac node says 越南" {
		t.Fatalf("clear audit %q", why)
	}
	r, err := n.Perform(ctx, "set_label", map[string]any{"instance_id": "inst-missing", "label": "x"}, "admin-1")
	if err != nil || r["state"] != "not_found" {
		t.Fatalf("missing node %v %v", r, err)
	}
}

// TestNodePlanDraftOps: an admin draft is validated, cannot be published
// directly while the owner's delegation is off, and can be discarded.
func TestNodePlanDraftOps(t *testing.T) {
	n, _ := nodePageFixture(t, 4)
	db := n.accounts.DB()
	for _, s := range nodeconfig.Schema {
		_, _ = db.Exec(s)
	}
	ctx := context.Background()
	draft := map[string]any{"instance_id": "inst-3", "name": "Codex Year", "category": "Codex", "seats": int64(1), "price_minor": int64(9900), "currency": "USD", "period": "year", "max": int64(0), "note": "try"}
	r, err := n.Perform(ctx, "plan_draft", draft, "admin-1")
	if err != nil || r["state"] != "draft_saved" {
		t.Fatalf("draft %v %v", r, err)
	}
	did := r["draft"].(string)
	bad := map[string]any{}
	for k, v := range draft {
		bad[k] = v
	}
	bad["period"] = "week"
	if r, _ := n.Perform(ctx, "plan_draft", bad, "admin-1"); r["state"] != "refused" || r["code"] != "invalid_period" {
		t.Fatalf("invalid draft %v", r)
	}
	if r, _ := n.Perform(ctx, "plan_draft_publish", map[string]any{"instance_id": "inst-3", "draft": did}, "admin-1"); r["state"] != "refused" || r["code"] != "delegation_off" {
		t.Fatalf("publish without delegation %v", r)
	}
	if r, _ := n.Perform(ctx, "plan_draft_discard", map[string]any{"instance_id": "inst-3", "draft": did}, "admin-1"); r["state"] != "draft_discarded" {
		t.Fatalf("discard %v", r)
	}
	var plans int
	_ = db.QueryRow(`SELECT count(*) FROM node_plans WHERE instance_id='inst-3'`).Scan(&plans)
	if plans != 0 {
		t.Fatal("a draft went on sale")
	}
	full, _ := n.Perform(ctx, "full", map[string]any{"instance_id": "inst-3"}, "admin-1")
	if d := full["plan_drafts"].([]any); len(d) != 1 || d[0].(map[string]any)["state"] != "discarded" {
		t.Fatalf("drafts in full %v", d)
	}
}
