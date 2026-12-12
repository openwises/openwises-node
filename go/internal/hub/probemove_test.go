package hub

import (
	"errors"
	"testing"
)

func TestCheckWithPrevious(t *testing.T) {
	const (
		zone    = "openwises.com"
		oldHost = "nxx127ff8b939398947ea43459e32ea6690.openwises.com"
		newHost = "ows127ff8b939398947ea43459e32ea6690.openwises.com"
	)
	answers := func(onHost string) func(map[string]any, string) (map[string]any, error) {
		return func(row map[string]any, _ string) (map[string]any, error) {
			if row["hostname"] != onHost {
				return nil, errors.New("probe failed")
			}
			return map[string]any{"hostname": row["hostname"], "https_ok": true}, nil
		}
	}
	row := map[string]any{"hostname": newHost, "previous_hostname": oldHost}
	// Agent already moved: the new name answers.
	if out, err := checkWithPrevious(row, "c", zone, answers(newHost)); err != nil || out["hostname"] != newHost {
		t.Fatalf("new name: %v %v", out, err)
	}
	// Agent not moved yet: the previous name answers, the result names the new one.
	if out, err := checkWithPrevious(row, "c", zone, answers(oldHost)); err != nil || out["hostname"] != newHost {
		t.Fatalf("previous name: %v %v", out, err)
	}
	if row["hostname"] != newHost {
		t.Fatal("row mutated")
	}
	// No previous name, or one that is not this node's move: no fallback.
	for _, r := range []map[string]any{
		{"hostname": newHost},
		{"hostname": newHost, "previous_hostname": "nxx000000000000000000000000000000000.openwises.com"},
	} {
		if _, err := checkWithPrevious(r, "c", zone, answers(oldHost)); err == nil {
			t.Fatalf("fallback without a move: %v", r)
		}
	}
}
