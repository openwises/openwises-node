package liveentry

import (
	"context"
	"fmt"
	"strings"
	"testing"
)

// -15a nodeadmin.node_policy and nodeadmin.seat_issues.
func TestNodePolicyAndSeatIssuesOps(t *testing.T) {
	a := nodeSeatAccounts(t)
	n := nodeAdmin{accounts: a, hub: func() *HubAssembly { return nil }}
	ctx := context.Background()
	op := func(week string, h5, all bool, note string) map[string]any {
		t.Helper()
		r, err := n.Perform(ctx, "node_policy", map[string]any{"instance_id": "inst-1", "week": week, "no_h5": h5, "methods_all": all, "note": note}, "root")
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	if _, err := n.Perform(ctx, "node_policy", map[string]any{"instance_id": "inst-1", "week": "90"}, "root"); err == nil {
		t.Fatal("short payload accepted")
	}
	if r := op("49", false, false, "x"); r["state"] != "invalid_policy" {
		t.Fatalf("49 %v", r)
	}
	if r := op("abc", false, false, "x"); r["state"] != "invalid_policy" {
		t.Fatalf("abc %v", r)
	}
	if r := op("90", false, false, " "); r["state"] != "note_required" {
		t.Fatalf("no note %v", r)
	}
	if r := op("90", true, true, "pilot"); r["state"] != "saved" {
		t.Fatalf("save %v", r)
	}
	d, _ := n.Perform(ctx, "detail", map[string]any{"instance_id": "inst-1"}, "root")
	pol := d["policy"].(map[string]any)
	if pol["week_stop_pct"] != int64(90) || pol["no_h5_limit"] != true || pol["methods_all"] != true || pol["methods_active"] != false || pol["note"] != "pilot" {
		t.Fatalf("detail policy %v", pol)
	}
	var c int
	_ = a.DB().QueryRow(`SELECT count(*) FROM auth_audit WHERE actor='admin-plane:root' AND action LIKE 'node.policy:inst-1:%'`).Scan(&c)
	if c != 1 {
		t.Fatalf("audit %d", c)
	}
	// Upstream rows and a Desktop seat_error feed 席位异常; the paid
	// seat on a node without a heartbeat for long is listed too.
	now := a.Now()
	for _, q := range []string{
		fmt.Sprintf(`INSERT INTO node_upstream_state(instance_id,ref,family,tier,status,until,h5_used,week_used,week_reset,changed_at,updated) VALUES('inst-1','0123456789ab','claude','max_5x','needs_login',0,-1,-1,0,0,%d)`, now),
		fmt.Sprintf(`INSERT INTO node_upstream_state(instance_id,ref,family,tier,status,until,h5_used,week_used,week_reset,changed_at,updated) VALUES('inst-1','ba9876543210','claude','max_5x','exhausted',%d,20,95,%d,0,%d)`, now+3600, now+3600, now),
		fmt.Sprintf(`INSERT INTO node_upstream_state(instance_id,ref,family,tier,status,until,h5_used,week_used,week_reset,changed_at,updated) VALUES('inst-1','aaaaaaaaaaaa','codex','plus','ok',0,1,1,0,0,%d)`, now),
		fmt.Sprintf(`INSERT INTO seat_compensations(id,seat_ref,instance_id,owner_uid,customer_id,extend_seconds,old_end,new_end,amount_minor,currency,created,updated) VALUES('c1','seat-1','inst-1','owner-1','owner-1',7200,1,7201,250,'usd',%d,%d)`, now, now),
		fmt.Sprintf(`INSERT INTO desktop_reports(customer_id,at,kind,version,os,result,summary,detail,code) VALUES('owner-1',%d,'seat_error','0.3.20','macOS','warning','rate_limit · claude · 3×','{"seat_ref":"sco_x","node_id":"inst-1","seen_at":%d}','')`, now, now-60),
	} {
		if _, err := a.DB().Exec(q); err != nil {
			t.Fatal(q, err)
		}
	}
	d, _ = n.Perform(ctx, "detail", map[string]any{"instance_id": "inst-1"}, "root")
	if ups := d["upstream"].([]any); len(ups) != 3 {
		t.Fatalf("detail upstream %v", ups)
	}
	r, err := n.Perform(ctx, "seat_issues", map[string]any{}, "root")
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range r["rows"].([]any) {
		if c := row.([]any); c[0] == "compensation" && (c[2] != "seat-1" || c[3] != "+2 h · owed USD 2.50") {
			t.Fatalf("compensation row %v", c)
		}
	}
	kinds := map[string]int{}
	for _, row := range r["rows"].([]any) {
		kinds[row.([]any)[0].(string)]++
	}
	if kinds["seat_error"] != 1 || kinds["upstream_signed_out"] != 1 || kinds["week_stop"] != 1 || kinds["node_offline"] != 1 || kinds["compensation"] != 1 || len(kinds) != 5 {
		t.Fatalf("issues %v", kinds)
	}
	if _, err := n.Perform(ctx, "seat_issues", map[string]any{"x": 1}, "root"); err == nil {
		t.Fatal("payload accepted")
	}
	// -15r additive fields: structured upstream fields by row index and the
	// node names (permanent number; place when the directory has one).
	extra, _ := r["extra"].(map[string]any)
	ups := 0
	for i, row := range r["rows"].([]any) {
		kind := row.([]any)[0]
		e, ok := extra[fmt.Sprint(i)].(map[string]any)
		if kind != "upstream_signed_out" && kind != "week_stop" {
			if ok {
				t.Fatalf("extra on %v", kind)
			}
			continue
		}
		ups++
		if !ok || e["family"] != "claude" || e["tier"] != "max_5x" {
			t.Fatalf("extra %v %v", kind, e)
		}
		if until, _ := e["until"].(int64); kind == "week_stop" && until != now+3600 || kind == "upstream_signed_out" && until != 0 {
			t.Fatalf("until %v %v", kind, e)
		}
	}
	if ups != 2 {
		t.Fatalf("upstream extras %d", ups)
	}
	if _, err := a.DB().Exec(`CREATE TABLE IF NOT EXISTS node_numbers(instance_id TEXT PRIMARY KEY,node_no INTEGER NOT NULL UNIQUE,assigned_at INTEGER NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	if _, err := a.DB().Exec(`INSERT OR REPLACE INTO node_numbers VALUES('inst-1',7,1)`); err != nil {
		t.Fatal(err)
	}
	r, _ = n.Perform(ctx, "seat_issues", map[string]any{}, "root")
	if nm, _ := r["nodes"].(map[string]any)["inst-1"].(map[string]any); nm == nil || nm["no"] != int64(7) {
		t.Fatalf("nodes %v", r["nodes"])
	}
	l, err := n.Perform(ctx, "seat_issues", map[string]any{"labels": []any{"inst-1", "inst-none"}}, "root")
	if err != nil || len(l) != 1 || len(l["nodes"].(map[string]any)) != 1 {
		t.Fatalf("labels %v %v", l, err)
	}
	for _, bad := range []map[string]any{{"labels": "inst-1"}, {"labels": []any{1}}, {"labels": []any{}, "x": 1}} {
		if _, err := n.Perform(ctx, "seat_issues", bad, "root"); err == nil {
			t.Fatalf("bad labels payload %v accepted", bad)
		}
	}
	big := make([]any, 0, 400)
	for i := 0; i < 300; i++ {
		big = append(big, []any{"seat_error", strings.Repeat("i", 200), strings.Repeat("s", 200), "d", "1", "c"})
	}
	if out := seatIssuesAnswer(big, map[string]any{"0": map[string]any{}}, map[string]any{"x": map[string]any{}}, 1); out["nodes"] != nil || out["extra"] != nil || out["rows"] == nil {
		t.Fatal("oversized answer kept the optional fields")
	}
}
