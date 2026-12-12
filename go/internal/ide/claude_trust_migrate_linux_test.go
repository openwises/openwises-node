//go:build linux

package ide

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestMigrateClaudeTrust(t *testing.T) {
	home, _ := settingsHome(t, "")
	read := func() map[string]any {
		b, err := os.ReadFile(filepath.Join(home.Path, ".claude.json"))
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]any
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	ws := filepath.Join(home.Path, "workspace")
	now := time.Date(2026, 11, 14, 3, 0, 0, 0, time.UTC)
	// missing file: created with the record only
	if r, err := MigrateClaudeTrust(home, now, false); err != nil || r.Status != "added" || r.Backup != "" {
		t.Fatal(r, err)
	}
	if p := read()["projects"].(map[string]any)[ws].(map[string]any); p["hasTrustDialogAccepted"] != true {
		t.Fatal("not trusted")
	}
	// existing file with other data: kept, backup written; second run unchanged
	if err := os.WriteFile(filepath.Join(home.Path, ".claude.json"), []byte(`{"numStartups":3,"projects":{"/x":{"a":1}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	r, err := MigrateClaudeTrust(home, now, false)
	if err != nil || r.Status != "added" || r.Backup != ".claude.json.openwises-bak-20261114T030000Z" {
		t.Fatal(r, err)
	}
	m := read()
	if m["numStartups"] != float64(3) || m["projects"].(map[string]any)["/x"] == nil || m["projects"].(map[string]any)[ws].(map[string]any)["hasTrustDialogAccepted"] != true {
		t.Fatalf("%v", m)
	}
	if r, err := MigrateClaudeTrust(home, now, false); err != nil || r.Status != "unchanged" {
		t.Fatal(r, err)
	}
}

func TestMigrateClaudeFirstRun(t *testing.T) {
	home, _ := settingsHome(t, "")
	path := filepath.Join(home.Path, ".claude.json")
	now := time.Date(2026, 11, 21, 5, 0, 0, 0, time.UTC)
	// an already trusted seat whose first run was never finished (pilot node 2026-11-21)
	ws := filepath.Join(home.Path, "workspace")
	seed := `{"numStartups":2,"theme":"light","projects":{"` + ws + `":{"hasTrustDialogAccepted":true}}}`
	if err := os.WriteFile(path, []byte(seed), 0o600); err != nil {
		t.Fatal(err)
	}
	r, err := MigrateClaudeFirstRun(home, now, false)
	if err != nil || r.Status != "added" || len(r.Added) != 1 || r.Added[0] != "onboarding" || r.Backup == "" {
		t.Fatal(r, err)
	}
	b, _ := os.ReadFile(path)
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	if m["hasCompletedOnboarding"] != true || m["hasSeenAutoDefaultNudge"] != true || m["theme"] != "light" || m["numStartups"] != float64(2) {
		t.Fatalf("%v", m)
	}
	if r, err := MigrateClaudeFirstRun(home, now, false); err != nil || r.Status != "unchanged" {
		t.Fatal(r, err)
	}
	// the trust-only migration leaves the first-run keys alone
	home2, _ := settingsHome(t, "")
	if _, err := MigrateClaudeTrust(home2, now, false); err != nil {
		t.Fatal(err)
	}
	b, _ = os.ReadFile(filepath.Join(home2.Path, ".claude.json"))
	m = nil
	_ = json.Unmarshal(b, &m)
	if _, ok := m["hasCompletedOnboarding"]; ok {
		t.Fatalf("trust-only wrote onboarding: %v", m)
	}
}
