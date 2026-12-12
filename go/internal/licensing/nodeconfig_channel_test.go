package licensing_test

// Marketplace phase 2 over the real /instance/v1/node-config handler:
// the document reaches the bound instance until it reports the revision
// applied, then only the revision; usage reports land for its own
// main-site seats only.

import (
	"context"

	"encoding/json"
	"openwises/platform/internal/nodeplace"
	"strings"
	"testing"

	"openwises/platform/internal/nodeconfig"
)

func nodeConfigWorld(t *testing.T) (*ordersWorld, *nodeconfig.Service) {
	t.Helper()
	w := newOrdersWorld(t)
	svc := &nodeconfig.Service{DB: w.db, Now: w.env.Now, Origin: "https://openwises.com"}
	if err := svc.Initialize(); err != nil {
		t.Fatal(err)
	}
	// -18: the node has a city (plans go on sale only with one).
	if _, err := nodeplace.SetCity(context.Background(), w.db, "instance-A", "vn-hanoi", "test", 1); err != nil {
		t.Fatal(err)
	}
	w.rt.NodeConfig = svc
	return w, svc
}

func ncPoll(rev int64, usage []any) map[string]any {
	body := map[string]any{"schema_version": 1, "instance_id": "instance-A", "applied_rev": rev}
	if usage != nil {
		body["usage"] = usage
	}
	return body
}

func TestNodeConfigChannel(t *testing.T) {
	w, svc := nodeConfigWorld(t)
	code, out := w.post(t, nodeconfig.Path, ncPoll(0, nil), true)
	if code != 200 {
		t.Fatalf("first poll: %d %v", code, out)
	}
	if out["rev"].(json.Number).String() != "1" {
		t.Fatalf("rev: %v", out)
	}
	doc := out["config"].(map[string]any)
	if doc["center"] != "https://openwises.com" || doc["instance_id"] != "instance-A" || len(doc["plans"].([]any)) != 0 {
		t.Fatalf("doc: %v", doc)
	}
	secret := doc["admin_sso"].(map[string]any)["secret"].(string)
	if len(secret) != 64 {
		t.Fatalf("secret: %q", secret)
	}
	if _, ok := doc["prices"].(map[string]any)["models"].(map[string]any)["claude-opus-4-5"]; !ok {
		t.Fatal("official prices missing")
	}
	// The owner adds a plan with a Claude allowance: rev 2 (plus the
	// one-time seed bump).
	if err := svc.SavePlan(w.env.Owner, "instance-A", nodeconfig.Plan{Name: "Claude 标准版", AICategory: "Claude", Seats: 1, PriceMinor: 2000,
		Currency: "USD", Period: "month", Enabled: true, Limits: nodeconfig.Limits{"claude": {H5: 5_000_000}}}); err != nil {
		t.Fatal(err)
	}
	code, out = w.post(t, nodeconfig.Path, ncPoll(1, nil), true)
	if code != 200 || out["config"] == nil {
		t.Fatalf("after save: %d %v", code, out)
	}
	rev := out["rev"].(json.Number).String()
	plans := out["config"].(map[string]any)["plans"].([]any)
	if len(plans) != 1 {
		t.Fatalf("plans: %v", plans)
	}
	pl := plans[0].(map[string]any)
	if pl["name"] != "Claude 标准版" || pl["period"] != "month" || pl["currency"] != "USD" || pl["enabled"] != true ||
		pl["limits"].(map[string]any)["claude"].(map[string]any)["h5"] != "5" {
		t.Fatalf("plan wire: %v", pl)
	}
	if out["config"].(map[string]any)["admin_sso"].(map[string]any)["secret"] != secret {
		t.Fatal("secret changed between revisions")
	}
	// Applied: only the revision comes back; the owner page shows synced
	// and the admin sign-in becomes available.
	n, _ := json.Number(rev).Int64()
	code, out = w.post(t, nodeconfig.Path, ncPoll(n, nil), true)
	if code != 200 || out["config"] != nil {
		t.Fatalf("applied poll: %d %v", code, out)
	}
	st, err := svc.Load(w.env.Owner, "instance-A")
	if err != nil || !st.Synced() || !st.SSO {
		t.Fatalf("state: %+v %v", st, err)
	}
	// Malformed bodies are refused.
	for _, bad := range []map[string]any{
		{"schema_version": 1, "instance_id": "instance-A"},
		{"schema_version": 1, "instance_id": "instance-A", "applied_rev": 0, "usage": []any{map[string]any{"seat_ref": "x", "usage": map[string]any{}}}},
	} {
		if code, _ := w.post(t, nodeconfig.Path, bad, true); code != 400 {
			t.Fatalf("bad body accepted: %d %v", code, bad)
		}
	}
	if code, _ := w.post(t, nodeconfig.Path, ncPoll(0, nil), false); code == 200 {
		t.Fatal("unauthenticated poll accepted")
	}
}

func TestNodeConfigUsageOwnSeatsOnly(t *testing.T) {
	w, svc := nodeConfigWorld(t)
	own, other := refOf(300), refOf(301)
	w.seedMarketSeat(t, own, "cb_0123456789abcdef01234567", strings.Repeat("ab", 32))
	w.seedSeat(t, other, "instance-B", "cb_0123456789abcdef01234568")
	if _, err := w.db.Exec(`INSERT INTO seat_market(seat_ref,customer_id,instance_id,buyer_ref,reveal_secret,created) VALUES(?,'c2','instance-B','cb_0123456789abcdef01234568',?,1)`,
		other, strings.Repeat("cd", 32)); err != nil {
		t.Fatal(err)
	}
	usage := []any{
		map[string]any{"seat_ref": own, "usage": map[string]any{"claude": map[string]any{"h5": 40, "week": 12}}},
		map[string]any{"seat_ref": other, "usage": map[string]any{"codex": map[string]any{"h5": 1, "week": 1}}},
	}
	if code, out := w.post(t, nodeconfig.Path, ncPoll(0, usage), true); code != 200 {
		t.Fatalf("usage poll: %d %v", code, out)
	}
	got := svc.SeatUsageOf([]string{own, other})
	if len(got) != 1 || got[own]["claude"].H5 != 40 || got[own]["claude"].Week != 12 {
		t.Fatalf("usage: %v", got)
	}
	if nodeconfig.UsageLine("zh", "claude", got[own]["claude"]) != "Claude：本 5 小时已用 40%，本周已用 12%" {
		t.Fatal("zh line")
	}
}

// Node cloud IDE hostnames: the agent reports the node's IDE route
// labels with the poll; a valid list is stored for the tunnel broker, a
// malformed one is dropped without failing the poll, and an absent key
// leaves the stored set alone.
func TestNodeConfigIDEHosts(t *testing.T) {
	w, _ := nodeConfigWorld(t)
	a, b := "ide-"+strings.Repeat("a", 24), "ide-"+strings.Repeat("b", 24)
	stored := func() (string, string) {
		t.Helper()
		var hosts, digest string
		if err := w.db.QueryRow(`SELECT hosts,digest FROM node_ide_hosts WHERE instance_id='instance-A'`).Scan(&hosts, &digest); err != nil {
			return "", ""
		}
		return hosts, digest
	}
	body := ncPoll(0, nil)
	body["ide_hosts"] = []any{b, a}
	if code, out := w.post(t, nodeconfig.Path, body, true); code != 200 {
		t.Fatalf("ide poll: %d %v", code, out)
	}
	hosts, d1 := stored()
	if hosts != `["`+a+`","`+b+`"]` || len(d1) != 64 {
		t.Fatalf("stored %q %q", hosts, d1)
	}
	body = ncPoll(0, nil)
	body["ide_hosts"] = []any{"ide-NOPE"}
	if code, out := w.post(t, nodeconfig.Path, body, true); code != 200 {
		t.Fatalf("malformed ide poll: %d %v", code, out)
	}
	if hosts, _ := stored(); hosts != `["`+a+`","`+b+`"]` {
		t.Fatalf("malformed list changed the set: %q", hosts)
	}
	if code, _ := w.post(t, nodeconfig.Path, ncPoll(0, nil), true); code != 200 {
		t.Fatal("plain poll")
	}
	body = ncPoll(0, nil)
	body["ide_hosts"] = []any{}
	if code, _ := w.post(t, nodeconfig.Path, body, true); code != 200 {
		t.Fatal("empty ide poll")
	}
	if hosts, d2 := stored(); hosts != `[]` || d2 == d1 {
		t.Fatalf("empty list: %q", hosts)
	}
}
