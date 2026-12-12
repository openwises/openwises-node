//go:build linux

package ide

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestEnsureRemoteSSHSettings(t *testing.T) {
	dir := t.TempDir()
	_ = os.Chmod(dir, 0o700)
	home := ManagedHome{Path: dir, UID: os.Getuid(), GID: os.Getgid()}
	p := filepath.Join(dir, ".vscode-server/data/Machine/settings.json")
	if err := EnsureRemoteSSHSettings(home); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(`{"editor.fontSize": 15}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := EnsureRemoteSSHSettings(home); err != nil {
		t.Fatal(err)
	}
	var v map[string]any
	raw, _ := os.ReadFile(p)
	if json.Unmarshal(raw, &v) != nil || v["editor.fontSize"] != float64(15) || v[remoteSSHSettingsKey] != filepath.Join(dir, ".codex/openwises/launcher.py") {
		t.Fatalf("settings %s", raw)
	}
	if info, _ := os.Stat(filepath.Dir(p)); info.Mode().Perm() != 0o700 {
		t.Fatal("Machine dir not owner-only")
	}
	if err := os.WriteFile(p, []byte("// comment\n{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := EnsureRemoteSSHSettings(home); err != nil {
		t.Fatal(err)
	}
	if raw, _ = os.ReadFile(p); string(raw) != "// comment\n{}" {
		t.Fatal("non-JSON settings rewritten")
	}
}
