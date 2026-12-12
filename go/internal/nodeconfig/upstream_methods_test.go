package nodeconfig

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"testing"

	"openwises/platform/internal/identity"
)

func upstreamRow(ref, status string, week any) map[string]any {
	return map[string]any{"ref": ref, "family": "claude", "tier": "max_5x", "status": status, "until": float64(0),
		"h5_used": float64(10), "week_used": week, "week_reset": float64(testNow + 3600), "changed_at": float64(testNow - 60)}
}

func TestUpstreamStateReportAndAccepts(t *testing.T) {
	w := newRelayWorld(t, "")
	s := w.s
	ex := func(body map[string]any) map[string]any {
		t.Helper()
		req, err := Parse(body)
		if err != nil {
			t.Fatal(err)
		}
		var out map[string]any
		if err := w.store.WithConn(func(c *identity.Conn) error {
			var e error
			out, e = s.Exchange(c, req, testNow)
			return e
		}); err != nil {
			t.Fatal(err)
		}
		return out
	}
	base := func(extra map[string]any) map[string]any {
		b := map[string]any{"schema_version": float64(1), "instance_id": "inst-a", "applied_rev": float64(0)}
		for k, v := range extra {
			b[k] = v
		}
		return b
	}
	// Old agent: exactly {config, rev}.
	if out := ex(base(nil)); len(out) != 2 {
		t.Fatalf("old: %v", out)
	}
	// seat_policy alone (1.0.15) keeps {config, rev}; upstream_state adds accepts.
	if out := ex(base(map[string]any{"caps": []any{CapSeatPolicy}})); len(out) != 2 {
		t.Fatalf("seat_policy only: %v", out)
	}
	out := ex(base(map[string]any{"caps": []any{CapSeatPolicy, CapUpstreamState}}))
	if len(out) != 3 || fmt.Sprint(out["accepts"]) != "[upstream_state]" {
		t.Fatalf("upstream_state: %v", out)
	}
	// Report stored.
	rows := []any{upstreamRow("0123456789ab", "ok", float64(40)), upstreamRow("ba9876543210", "needs_login", nil)}
	ex(base(map[string]any{"caps": []any{CapUpstreamState}, "upstream": rows}))
	got := s.UpstreamStateOf("inst-a")
	if len(got) != 2 || got[0].Ref != "0123456789ab" || got[0].WeekUsed != 40 || got[1].WeekUsed != -1 || !got[1].SignedOut() || got[0].SignedOut() {
		t.Fatalf("stored %+v", got)
	}
	// The next report replaces the list.
	ex(base(map[string]any{"caps": []any{CapUpstreamState}, "upstream": []any{upstreamRow("0123456789ab", "exhausted", float64(95))}}))
	got = s.UpstreamStateOf("inst-a")
	if len(got) != 1 || !got[0].WeekStopped(testNow) {
		t.Fatalf("replaced %+v", got)
	}
	ids, probs := s.AllUpstreamProblems(testNow)
	if len(ids) != 1 || ids[0] != "inst-a" || probs[0].Status != "exhausted" {
		t.Fatalf("problems %v %+v", ids, probs)
	}
	// Malformed list: dropped, the exchange still works.
	bad := upstreamRow("0123456789ab", "ok", float64(140))
	if out := ex(base(map[string]any{"caps": []any{CapUpstreamState}, "upstream": []any{bad}})); out["rev"] == nil {
		t.Fatal("malformed upstream broke the exchange")
	}
	if len(s.UpstreamStateOf("inst-a")) != 1 {
		t.Fatal("malformed list replaced the stored rows")
	}
	// Without the cap the list is ignored.
	ex(base(map[string]any{"upstream": []any{}}))
	if len(s.UpstreamStateOf("inst-a")) != 1 {
		t.Fatal("list without the cap stored")
	}
	for _, r := range []map[string]any{
		func() map[string]any { r := upstreamRow("0123456789ab", "ok", nil); delete(r, "tier"); return r }(),
		func() map[string]any { r := upstreamRow("0123456789ab", "ok", nil); r["x"] = 1; return r }(),
		upstreamRow("XYZ", "ok", nil), upstreamRow("0123456789ab", "boom", nil),
	} {
		if _, ok := parseUpstream([]any{r}, false); ok {
			t.Fatalf("accepted %v", r)
		}
	}
}

func TestBuyerSSOCarriesMethodsOnlyWithFlagAndCap(t *testing.T) {
	s := testService(t)
	if _, err := s.DB.Exec(`CREATE TABLE IF NOT EXISTS auth_audit(actor TEXT,action TEXT,at INTEGER)`); err != nil {
		t.Fatal(err)
	}
	state := strings.Repeat("c3", 16)
	acct := strings.Repeat("d", 32)
	if _, err := s.Load("owner", "inst-a"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB.Exec(`UPDATE node_config SET applied_rev=rev WHERE instance_id='inst-a'`); err != nil {
		t.Fatal(err)
	}
	var secret string
	_ = s.DB.QueryRow(`SELECT sso_secret FROM node_config WHERE instance_id='inst-a'`).Scan(&secret)
	get := func() url.Values {
		target, err := s.BuyerAccountSSO(acct, "a@example.com", true, "inst-a", "nabc.openwises.com", state)
		if err != nil {
			t.Fatal(err)
		}
		u, _ := url.Parse(target)
		return u.Query()
	}
	if q := get(); q.Has("methods") || q.Has("msig") {
		t.Fatal("methods without flag")
	}
	if err := s.SetNodePolicy(context.Background(), "inst-a", NodePolicy{MethodsAll: true, Note: "enterprise"}, "admin-plane:a"); err != nil {
		t.Fatal(err)
	}
	if q := get(); q.Has("methods") {
		t.Fatal("methods to a node without the cap")
	}
	if _, err := s.DB.Exec(`INSERT INTO node_caps(instance_id,caps,updated) VALUES('inst-a','update_check,methods',1)`); err != nil {
		t.Fatal(err)
	}
	q := get()
	if q.Get("methods") != "all" || q.Get("msig") != MethodsSig(secret, "inst-a", "nabc.openwises.com", state, q.Get("n")) {
		t.Fatalf("methods: %v", q)
	}
	// Known vector (node 1.0.16 ssoMethodsSig computes the same message).
	if MethodsSig("k", "i", "h", "s", "n") == MethodsSig("k", "i", "h", "s", "m") {
		t.Fatal("nonce not signed")
	}
}
