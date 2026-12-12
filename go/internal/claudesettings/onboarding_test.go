package claudesettings

import (
	"encoding/json"
	"testing"
)

func TestSeedOnboarding(t *testing.T) {
	out, err := SeedOnboarding([]byte(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatal(err)
	}
	if got["hasCompletedOnboarding"] != true || got["theme"] != "dark" || got["hasSeenAutoDefaultNudge"] != true {
		t.Fatalf("empty: %s", out)
	}
	// A user's own choices and other keys are kept.
	in := `{"theme":"light","hasSeenAutoDefaultNudge":false,"projects":{"/home/u/workspace":{"hasTrustDialogAccepted":true}},"numStartups":7}`
	out, err = SeedOnboarding([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	got = nil
	_ = json.Unmarshal(out, &got)
	if got["theme"] != "light" || got["hasSeenAutoDefaultNudge"] != false || got["hasCompletedOnboarding"] != true || got["numStartups"] != float64(7) {
		t.Fatalf("kept: %s", out)
	}
	if p, _ := got["projects"].(map[string]any); p == nil || p["/home/u/workspace"] == nil {
		t.Fatalf("projects lost: %s", out)
	}
	// hasCompletedOnboarding false is corrected; a fully seeded file is returned unchanged.
	out, _ = SeedOnboarding([]byte(`{"hasCompletedOnboarding":false,"theme":"dark","hasSeenAutoDefaultNudge":true}`))
	if string(out) == `{"hasCompletedOnboarding":false,"theme":"dark","hasSeenAutoDefaultNudge":true}` {
		t.Fatal("false not corrected")
	}
	done := []byte(`{"hasCompletedOnboarding": true, "theme": "dark", "hasSeenAutoDefaultNudge": true}`)
	if out, _ = SeedOnboarding(done); string(out) != string(done) {
		t.Fatalf("seeded file rewritten: %s", out)
	}
	for _, bad := range []string{`[]`, `{"a":`, `"x"`} {
		if _, err := SeedOnboarding([]byte(bad)); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
}
