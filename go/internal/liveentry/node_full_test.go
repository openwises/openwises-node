package liveentry

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"openwises/platform/internal/nodealerts"
	"openwises/platform/internal/nodeconfig"
	"openwises/platform/internal/portal"
)

// TestNodeFullSectionsNoSecrets: nodeadmin.full answers every section,
// never carries a secret (SSO secret, connector envelope, raw perf record)
// and fits one channel message.
func TestNodeFullSectionsNoSecrets(t *testing.T) {
	n, now := nodePageFixture(t, 4)
	db := n.accounts.DB()
	for _, s := range append(append([]string{}, nodeconfig.Schema...), portal.DesktopPerfSchema...) {
		_, _ = db.Exec(s)
	}
	for _, q := range []string{
		`UPDATE instance_connector_delivery SET envelope='ENVELOPE-SECRET-123' WHERE instance_id='inst-3'`,
		`INSERT INTO node_config(instance_id,rev,applied_rev,applied_at,polled,sso_secret,updated) VALUES('inst-3',4,3,1,` + itoa(now-60) + `,'SSO-SECRET-456',1)`,
		`INSERT INTO desktop_perf(customer_id,at,app_ver,os,instance_id,route,transport,country,record) VALUES('buyer-1',` + itoa(now-120) + `,'0.3.20','macOS','inst-3','direct','ssh','VN','{"v":1,"rtt":87,"open":420,"outcome":"ok","seat_ref":"RAW-RECORD-789"}')`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(q, err)
		}
	}
	if err := nodealerts.UptimeSample(db, now); err != nil {
		t.Fatal(err)
	}
	r, err := n.Perform(context.Background(), "full", map[string]any{"instance_id": "inst-3"}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(r)
	for _, secret := range []string{"ENVELOPE-SECRET-123", "SSO-SECRET-456", "RAW-RECORD-789"} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("secret %s in answer", secret)
		}
	}
	if len(raw) > nodeFullBudget {
		t.Fatalf("answer too large: %d", len(raw))
	}
	for _, k := range []string{"identity", "location", "health", "version", "seats", "capacity", "plans", "money", "network", "diagnostics", "issues", "audit"} {
		if _, ok := r[k]; !ok {
			t.Fatalf("section %s missing", k)
		}
	}
	id := r["identity"].(map[string]any)
	if id["node_no"] != int64(3) || id["hostname"] != "ows000003.example.invalid" {
		t.Fatalf("identity %v", id)
	}
	if id["seat_iso"] != "" || id["seat_iso_codes"] != "" {
		t.Fatalf("seat isolation without a report: %v", id)
	}
	// node 1.0.19 seat isolation state reaches the admin page.
	if _, err := db.Exec(`INSERT INTO node_seat_iso(instance_id,result,codes,since,updated) VALUES('inst-3','degraded','read_node,dmesg',1,1)`); err != nil {
		t.Fatal(err)
	}
	r2, err := n.Perform(context.Background(), "full", map[string]any{"instance_id": "inst-3"}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	if id := r2["identity"].(map[string]any); id["seat_iso"] != "degraded" || id["seat_iso_codes"] != "read_node,dmesg" {
		t.Fatalf("seat isolation %v", id)
	}
	if loc := r["location"].(map[string]any); loc["connector"] != int64(1) || loc["country"] != "US" {
		t.Fatalf("location %v", loc)
	}
	h := r["health"].(map[string]any)
	if h["up30"] != int64(0) || h["rev"] != int64(4) || h["applied"] != int64(3) {
		t.Fatalf("health %v", h)
	}
	perf := r["network"].(map[string]any)["perf"].([]any)
	if len(perf) != 1 || perf[0].(map[string]any)["rtt"] != int64(87) || perf[0].(map[string]any)["record"] != nil {
		t.Fatalf("perf %v", perf)
	}
	if _, err := n.Perform(context.Background(), "full", map[string]any{"instance_id": "inst-3", "x": 1}, "admin"); err == nil {
		t.Fatal("extra key accepted")
	}
}

func itoa(n int64) string { b, _ := json.Marshal(n); return string(b) }

// TestFitAnswerTrims: an oversized answer is cut to the budget.
func TestFitAnswerTrims(t *testing.T) {
	long := []any{}
	for i := 0; i < 2000; i++ {
		long = append(long, map[string]any{"action": strings.Repeat("x", 100)})
	}
	out := fitAnswer(map[string]any{"audit": long})
	raw, _ := json.Marshal(out)
	if len(raw) > nodeFullBudget || out["trimmed"] != true {
		t.Fatalf("not trimmed: %d", len(raw))
	}
}
