//go:build linux

package ide

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestWriteAIStatusSnapshot(t *testing.T) {
	dir := t.TempDir()
	if e := os.Chmod(dir, 0o700); e != nil {
		t.Fatal(e)
	}
	home := ManagedHome{Path: dir, UID: os.Getuid(), GID: os.Getgid()}
	for _, code := range []string{"unavailable", "configured"} {
		if e := WriteAIStatusSnapshot(home, "https://ows.example.com", code, time.Unix(1794600000, 0)); e != nil {
			t.Fatal(e)
		}
	}
	p := filepath.Join(dir, ".config/openwises/ide-ai-status.json")
	info, e := os.Lstat(p)
	if e != nil || info.Mode().Perm() != 0o600 {
		t.Fatal("snapshot mode", e)
	}
	if d, _ := os.Lstat(filepath.Dir(p)); d.Mode().Perm() != 0o700 {
		t.Fatal("openwises dir mode")
	}
	raw, _ := os.ReadFile(p)
	var v struct {
		Schema    int    `json:"schema"`
		PortalURL string `json:"portal_url"`
		Tools     map[string]struct {
			Code  string            `json:"code"`
			Label map[string]string `json:"label"`
		} `json:"tools"`
	}
	if json.Unmarshal(raw, &v) != nil || v.Schema != 1 || v.PortalURL != "https://ows.example.com/portal#codex-ide-guide" || v.Tools["codex"].Code != "configured" || v.Tools["codex"].Label["en"] == "" {
		t.Fatalf("snapshot %s", raw)
	}
	if codexSnapshotCode(CodexOutcomeNotConfigured) != "" {
		t.Fatal("unwired bridge must not publish")
	}
}
