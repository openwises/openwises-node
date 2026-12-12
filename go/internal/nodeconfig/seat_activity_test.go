package nodeconfig

import (
	"fmt"
	"testing"

	"openwises/platform/internal/identity"
)

// node 1.0.24 seat_activity: optional last_active / conv_24h per seat,
// bounded, both or neither.
func TestParseUsageSeatActivity(t *testing.T) {
	ref := "sco_0123456789abcdef0123456789abcdef"
	ok := []any{map[string]any{"seat_ref": ref, "usage": map[string]any{}, "last_active": int64(1795900000), "conv_24h": int64(3)}}
	got, good := parseUsage(ok)
	if !good || len(got) != 1 || !got[0].HasActivity || got[0].LastActive != 1795900000 || got[0].Conv24h != 3 {
		t.Fatalf("parse: %v %+v", good, got)
	}
	if got, good := parseUsage([]any{map[string]any{"seat_ref": ref, "usage": map[string]any{}}}); !good || got[0].HasActivity {
		t.Fatal("without activity")
	}
	for _, bad := range []map[string]any{
		{"seat_ref": ref, "usage": map[string]any{}, "last_active": int64(1)},
		{"seat_ref": ref, "usage": map[string]any{}, "last_active": int64(-1), "conv_24h": int64(0)},
		{"seat_ref": ref, "usage": map[string]any{}, "last_active": MaxLastActive + 1, "conv_24h": int64(0)},
		{"seat_ref": ref, "usage": map[string]any{}, "last_active": int64(0), "conv_24h": int64(MaxConv24h + 1)},
	} {
		if _, good := parseUsage([]any{bad}); good {
			t.Errorf("accepted %v", bad)
		}
	}
}

// The centre lists seat_activity in accepts only for an agent that
// declared it.
func TestSeatActivityAccepted(t *testing.T) {
	w := newRelayWorld(t, "")
	ex := func(body map[string]any) map[string]any {
		t.Helper()
		req, err := Parse(body)
		if err != nil {
			t.Fatal(err)
		}
		var out map[string]any
		if err := w.store.WithConn(func(c *identity.Conn) error {
			var e error
			out, e = w.s.Exchange(c, req, testNow)
			return e
		}); err != nil {
			t.Fatal(err)
		}
		return out
	}
	base := map[string]any{"schema_version": float64(1), "instance_id": "inst-a", "applied_rev": float64(0)}
	if out := ex(base); len(out) != 2 {
		t.Fatalf("old agent: %v", out)
	}
	base["caps"] = []any{CapSeatActivity}
	if out := ex(base); fmt.Sprint(out["accepts"]) != "[seat_activity]" {
		t.Fatalf("seat_activity: %v", out)
	}
}
