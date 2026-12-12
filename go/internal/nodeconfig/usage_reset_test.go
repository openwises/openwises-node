package nodeconfig

import "testing"

func TestParseUsageResetKey(t *testing.T) {
	ref := "sco_" + "0123456789abcdef0123456789abcdef"
	ok := []any{map[string]any{"seat_ref": ref, "usage": map[string]any{"claude": map[string]any{"h5": 84, "week": 30, "h5_reset": 1795290000}}}}
	u, good := parseUsage(ok)
	if !good || u[0].Usage["claude"].H5Reset != 1795290000 {
		t.Fatalf("%v %v", u, good)
	}
	for _, bad := range []map[string]any{{"h5": 1, "week": 1, "other": 1}, {"h5": 1, "week": 1, "h5_reset": -1}, {"h5": 1, "week": 1, "h5_reset": "x"}} {
		if _, good := parseUsage([]any{map[string]any{"seat_ref": ref, "usage": map[string]any{"claude": bad}}}); good {
			t.Fatalf("accepted %v", bad)
		}
	}
}
