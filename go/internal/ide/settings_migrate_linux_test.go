//go:build linux

package ide

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func settingsHome(t *testing.T, content string) (ManagedHome, string) {
	t.Helper()
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, ".local/share/code-server/User")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{".local", ".local/share", ".local/share/code-server", ".local/share/code-server/User"} {
		os.Chmod(filepath.Join(root, d), 0700)
	}
	p := filepath.Join(dir, "settings.json")
	if content != "" {
		if err := os.WriteFile(p, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	return ManagedHome{Path: root, UID: os.Getuid(), GID: os.Getgid()}, p
}

func TestMigrateIDESettingsAppendsOnlyMissing(t *testing.T) {
	orig := "{\n    // not allowed\n}\n"
	home, _ := settingsHome(t, orig)
	if r, err := MigrateIDESettings(home, time.Unix(0, 0), false); err != nil || r.Status != "not_plain_json" {
		t.Fatal(r, err)
	}

	orig = `{"workbench.startupEditor":"none","explorer.confirmPasteNative":true,"editor.fontSize": 15}` + "\n"
	home, p := settingsHome(t, orig)
	now := time.Date(2026, 11, 11, 8, 0, 0, 0, time.UTC)
	dry, err := MigrateIDESettings(home, now, true)
	if err != nil || dry.Status != "added" || len(dry.Added) != len(SettingsMigrationKeys)-1+len(SettingsForcedKeys) {
		t.Fatal(dry, err)
	}
	if b, _ := os.ReadFile(p); string(b) != orig {
		t.Fatal("dry run wrote")
	}
	r, err := MigrateIDESettings(home, now, false)
	if err != nil || r.Status != "added" || len(r.Added) != len(SettingsMigrationKeys)-1+len(SettingsForcedKeys) || r.Backup != "settings.json.openwises-bak-20261111T080000Z" {
		t.Fatal(r, err)
	}
	b, _ := os.ReadFile(p)
	if !strings.HasPrefix(string(b), `{"workbench.startupEditor":"none","explorer.confirmPasteNative":true,"editor.fontSize": 15`) {
		t.Fatalf("existing bytes changed: %s", b)
	}
	var obj map[string]any
	if err := json.Unmarshal(b, &obj); err != nil {
		t.Fatalf("result not JSON: %v\n%s", err, b)
	}
	if obj["explorer.confirmPasteNative"] != true || obj["editor.fontSize"] != float64(15) || obj["markdown.editor.drop.enabled"] != "always" ||
		obj["markdown.copyFiles.destination"].(map[string]any)["**/*"] != "images/" || len(obj) != 17 || obj["extensions.autoUpdate"] != false || obj["extensions.autoCheckUpdates"] != false {
		t.Fatalf("%v", obj)
	}
	if bk, _ := os.ReadFile(filepath.Join(filepath.Dir(p), r.Backup)); string(bk) != orig {
		t.Fatal("backup differs")
	}
	if st, _ := os.Stat(p); st.Mode().Perm() != 0600 {
		t.Fatal(st.Mode())
	}
	// idempotent
	r2, err := MigrateIDESettings(home, now.Add(time.Hour), false)
	if err != nil || r2.Status != "unchanged" {
		t.Fatal(r2, err)
	}
	if b2, _ := os.ReadFile(p); string(b2) != string(b) {
		t.Fatal("second run changed the file")
	}
	ents, _ := os.ReadDir(filepath.Dir(p))
	if len(ents) != 2 {
		t.Fatalf("leftover files: %v", ents)
	}

	// empty object
	home, p = settingsHome(t, "{}")
	if r, err := MigrateIDESettings(home, now, false); err != nil || len(r.Added) != len(SettingsMigrationKeys)+len(SettingsForcedKeys) {
		t.Fatal(r, err)
	}
	b, _ = os.ReadFile(p)
	if err := json.Unmarshal(b, &obj); err != nil {
		t.Fatalf("%v %s", err, b)
	}

	// no settings file yet (new IDE writes the defaults itself)
	home, _ = settingsHome(t, "")
	if r, err := MigrateIDESettings(home, now, false); err != nil || r.Status != "no_settings" {
		t.Fatal(r, err)
	}
}

func TestMigrateIDESettingsRefusesUnsafePaths(t *testing.T) {
	home, p := settingsHome(t, "{}")
	other := filepath.Join(t.TempDir(), "elsewhere.json")
	os.WriteFile(other, []byte("{}"), 0600)
	os.Remove(p)
	if err := os.Symlink(other, p); err != nil {
		t.Fatal(err)
	}
	if _, err := MigrateIDESettings(home, time.Now(), false); err == nil {
		t.Fatal("symlinked settings followed")
	}
	home, p = settingsHome(t, "{}")
	os.Chmod(p, 0666)
	if _, err := MigrateIDESettings(home, time.Now(), false); err == nil {
		t.Fatal("world-writable settings accepted")
	}
	home, _ = settingsHome(t, "{}")
	os.Chmod(filepath.Join(home.Path, ".local"), 0777)
	if _, err := MigrateIDESettings(home, time.Now(), false); err == nil {
		t.Fatal("world-writable directory accepted")
	}
}

// The node pins its IDE extensions: an existing auto-update setting is turned
// off in place, everything else in the file stays byte for byte.
func TestMigrateIDESettingsForcesExtensionAutoUpdateOff(t *testing.T) {
	orig := `{"extensions.autoUpdate": true, "editor.fontSize": 15, "extensions.autoCheckUpdates":"onlyEnabledExtensions"}` + "\n"
	home, p := settingsHome(t, orig)
	r, err := MigrateIDESettings(home, time.Unix(0, 0), false)
	if err != nil || r.Status != "added" {
		t.Fatal(r, err)
	}
	b, _ := os.ReadFile(p)
	if !strings.HasPrefix(string(b), `{"extensions.autoUpdate": false, "editor.fontSize": 15, "extensions.autoCheckUpdates":false`) {
		t.Fatalf("not replaced in place: %s", b)
	}
	var obj map[string]any
	if err := json.Unmarshal(b, &obj); err != nil || obj["extensions.autoUpdate"] != false || obj["extensions.autoCheckUpdates"] != false {
		t.Fatalf("%v %v", obj, err)
	}
	if r2, err := MigrateIDESettings(home, time.Unix(3600, 0), false); err != nil || r2.Status != "unchanged" {
		t.Fatal(r2, err)
	}
}
