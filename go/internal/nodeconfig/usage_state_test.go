package nodeconfig

import "testing"

// Node 1.0.14 adds an optional per-family usage state; the centre accepts it
// first (older nodes keep sending two keys).
func TestParseUsageState(t *testing.T) {
	ref := "sco_5aff7e5159d98d16b9578da347537aa2"
	ok := []any{map[string]any{"seat_ref": ref, "usage": map[string]any{"codex": map[string]any{"h5": int64(0), "week": int64(3)}},
		"state": map[string]any{"claude": "upstream_signed_out", "codex": "ok"}}}
	got, valid := parseUsage(ok)
	if !valid || len(got) != 1 || got[0].State["claude"] != "upstream_signed_out" || got[0].Usage["codex"].Week != 3 {
		t.Fatalf("state: %+v %v", got, valid)
	}
	old := []any{map[string]any{"seat_ref": ref, "usage": map[string]any{}}}
	if got, valid := parseUsage(old); !valid || got[0].State != nil {
		t.Fatalf("old shape: %+v %v", got, valid)
	}
	for _, bad := range []map[string]any{
		{"seat_ref": ref, "usage": map[string]any{}, "state": map[string]any{"claude": "broken"}},
		{"seat_ref": ref, "usage": map[string]any{}, "state": map[string]any{"gemini": "ok"}},
		{"seat_ref": ref, "usage": map[string]any{}, "other": map[string]any{}},
	} {
		if _, valid := parseUsage([]any{bad}); valid {
			t.Fatalf("accepted %v", bad)
		}
	}
}
