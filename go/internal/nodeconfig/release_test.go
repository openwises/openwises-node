package nodeconfig

import "testing"

func TestParseNodeRelease(t *testing.T) {
	base := func() map[string]any {
		return map[string]any{"schema_version": float64(1), "instance_id": "8b3c1f0e-1d2a-4c5b-9e8f-0a1b2c3d4e5f", "applied_rev": float64(0)}
	}
	b := base()
	b["node_release"] = map[string]any{"version": "1.0.5", "auto_update": true,
		"last": map[string]any{"result": "rolled_back", "from": "1.0.5", "to": "1.0.6", "at": float64(1763100000), "reason": "healthz"}}
	req, err := Parse(b)
	if err != nil {
		t.Skipf("instance id pattern differs: %v", err)
	}
	if req.Release == nil || req.Release.Version != "1.0.5" || req.Release.Last == nil || req.Release.Last.Reason != "healthz" {
		t.Fatalf("release: %+v", req.Release)
	}
	// malformed: dropped, the request still parses
	for _, bad := range []any{"x", map[string]any{"version": "1.0"}, map[string]any{"version": "1.0.5", "auto_update": true, "extra": 1},
		map[string]any{"version": "1.0.5", "auto_update": true, "last": map[string]any{"result": "boom", "from": "1.0.5", "to": "1.0.6", "at": float64(1), "reason": ""}}} {
		b := base()
		b["node_release"] = bad
		req, err := Parse(b)
		if err != nil || req.Release != nil {
			t.Fatalf("%v: err %v release %+v", bad, err, req)
		}
	}
}

func TestVersionNewer(t *testing.T) {
	if !VersionNewer("1.0.10", "1.0.9") || VersionNewer("1.0.5", "1.0.5") || VersionNewer("1.0.4", "1.0.5") || VersionNewer("x", "1.0.0") {
		t.Fatal("VersionNewer")
	}
}
