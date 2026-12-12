//go:build linux

package runtimes

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"

	"openwises/platform/internal/claudesettings"
)

func profileRequest(t *testing.T) ManagedClaudeProfileRequest {
	t.Helper()
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	return ManagedClaudeProfileRequest{Root: root, OwnerUID: os.Geteuid(), OwnerGID: os.Getegid(), OwnKey: "synthetic-existing-01234567890123456789", BaseURL: "https://gateway.example.invalid/"}
}
func profileFixture(t *testing.T, r ManagedClaudeProfileRequest, name, body string) {
	t.Helper()
	p := filepath.Join(r.Root, name)
	if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
}
func profileJSON(t *testing.T, r ManagedClaudeProfileRequest, name string) map[string]any {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(r.Root, name))
	if err != nil {
		t.Fatal(err)
	}
	var v map[string]any
	if json.Unmarshal(b, &v) != nil {
		t.Fatal("invalid applied JSON")
	}
	return v
}

func TestManagedClaudeProfileFourPaths(t *testing.T) {
	r := profileRequest(t)
	profileFixture(t, r, ClaudeGlobalSettings, `{"other":{"keep":true},"customApiKeyResponses":{"approved":["previous","previous"],"rejected":["other-key"],"extra":7}}`)
	for _, name := range []string{ClaudeUserSettings, ClaudeMachineSettings} {
		profileFixture(t, r, name, `{"extensions.autoUpdate":true,"editor.fontSize":15,"claudeCode.environmentVariables":[{"name":"OTHER","value":"keep"},{"name":"ANTHROPIC_AUTH_TOKEN","value":"synthetic-old"}]}`)
	}
	profileFixture(t, r, ClaudeNativeSettings, `{"unrelated":"keep","env":{"OTHER":"keep","ANTHROPIC_AUTH_TOKEN":"synthetic-old"}}`)
	if err := PreflightManagedClaudeProfile(r.Root, r.OwnerUID, r.OwnerGID); err != nil {
		t.Fatal(err)
	}
	result, err := ApplyManagedClaudeProfile(r)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{ClaudeGlobalSettings, ClaudeUserSettings, ClaudeNativeSettings, ClaudeMachineSettings}
	if result.Status != "configured_only" || !reflect.DeepEqual(result.CompletedPaths, want) || !reflect.DeepEqual(result.ChangedPaths, want) {
		t.Fatal("incorrect application order or result metadata")
	}
	global := profileJSON(t, r, ClaudeGlobalSettings)
	record := global["customApiKeyResponses"].(map[string]any)
	if !reflect.DeepEqual(record["approved"], []any{"previous", "01234567890123456789"}) || !reflect.DeepEqual(record["rejected"], []any{"other-key"}) || record["extra"] != float64(7) || global["other"].(map[string]any)["keep"] != true {
		t.Fatal("recognition did not preserve existing fields")
	}
	if global["hasCompletedOnboarding"] != true || global["theme"] != "dark" || global["hasSeenAutoDefaultNudge"] != true {
		t.Fatal("first-run onboarding not pre-seeded")
	}
	for _, name := range []string{ClaudeUserSettings, ClaudeMachineSettings} {
		v := profileJSON(t, r, name)
		if v["extensions.autoUpdate"] != true || v["editor.fontSize"] != float64(15) || v["claudeCode.disableLoginPrompt"] != true {
			t.Fatal("unrelated extension settings changed")
		}
		seen := map[string]string{}
		for _, item := range v["claudeCode.environmentVariables"].([]any) {
			m := item.(map[string]any)
			seen[m["name"].(string)] = m["value"].(string)
		}
		if seen["OTHER"] != "keep" || seen["ANTHROPIC_API_KEY"] != r.OwnKey || seen["ANTHROPIC_BASE_URL"] != "https://gateway.example.invalid" {
			t.Fatal("incorrect managed extension environment")
		}
		if _, ok := seen["ANTHROPIC_AUTH_TOKEN"]; ok {
			t.Fatal("obsolete token kept")
		}
	}
	native := profileJSON(t, r, ClaudeNativeSettings)
	env := native["env"].(map[string]any)
	if native["unrelated"] != "keep" || env["OTHER"] != "keep" || env["ANTHROPIC_API_KEY"] != r.OwnKey {
		t.Fatal("native merge lost fields")
	}
	if _, ok := env["ANTHROPIC_AUTH_TOKEN"]; ok {
		t.Fatal("obsolete native token kept")
	}
	for _, name := range want {
		info, err := os.Stat(filepath.Join(r.Root, name))
		if err != nil {
			t.Fatal(err)
		}
		st := info.Sys().(*syscall.Stat_t)
		if info.Mode().Perm() != 0600 || int(st.Uid) != r.OwnerUID || int(st.Gid) != r.OwnerGID {
			t.Fatal("settings ownership/mode changed")
		}
	}
	again, err := ApplyManagedClaudeProfile(r)
	if err != nil || len(again.ChangedPaths) != 0 || len(again.CompletedPaths) != 4 {
		t.Fatal("profile application not idempotent")
	}
	if strings.Contains(fmt.Sprintf("%+v %#v", r, r), r.OwnKey) {
		t.Fatal("request formatting leaked key")
	}
}

func TestManagedClaudeRejectedKeyPreventsAllWrites(t *testing.T) {
	r := profileRequest(t)
	original := `{"customApiKeyResponses":{"approved":["other"],"rejected":["01234567890123456789"]},"keep":true}`
	profileFixture(t, r, ClaudeGlobalSettings, original)
	result, err := ApplyManagedClaudeProfile(r)
	if !errors.Is(err, claudesettings.ErrKeyRejected) || len(result.ChangedPaths) != 0 || len(result.CompletedPaths) != 0 || result.Status != "" {
		t.Fatal("explicit rejection was overridden")
	}
	b, _ := os.ReadFile(filepath.Join(r.Root, ClaudeGlobalSettings))
	entries, _ := os.ReadDir(r.Root)
	if string(b) != original || len(entries) != 1 {
		t.Fatal("rejection wrote configuration, directories or lock")
	}
}

func TestManagedClaudePreflightBeforeKeyAndWrites(t *testing.T) {
	r := profileRequest(t)
	if err := PreflightManagedClaudeProfile(r.Root, r.OwnerUID, r.OwnerGID); err != nil {
		t.Fatal(err)
	}
	entries, _ := os.ReadDir(r.Root)
	if len(entries) != 0 {
		t.Fatal("read-only preflight created an object")
	}
	global := `{"customApiKeyResponses":{"approved":["keep"]}}`
	profileFixture(t, r, ClaudeGlobalSettings, global)
	profileFixture(t, r, ClaudeNativeSettings, `{"env":[]}`)
	if err := PreflightManagedClaudeProfile(r.Root, r.OwnerUID, r.OwnerGID); !errors.Is(err, claudesettings.ErrNativeEnv) {
		t.Fatal("preflight failed to validate native JSON")
	}
	if result, err := ApplyManagedClaudeProfile(r); !errors.Is(err, claudesettings.ErrNativeEnv) || len(result.ChangedPaths) != 0 {
		t.Fatal("invalid later JSON did not prevent first write")
	}
	b, _ := os.ReadFile(filepath.Join(r.Root, ClaudeGlobalSettings))
	if string(b) != global {
		t.Fatal("global recognition written before full preflight")
	}
	if _, err := os.Stat(filepath.Join(r.Root, ".openwises-runtime-settings.lock")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("failed preflight created writer lock")
	}
}

// A local adapter fault after two real writes verifies honest partial metadata.
// It is not a claim of an actual filesystem durability failure.
func TestManagedClaudePartialWriteMetadata(t *testing.T) {
	r := profileRequest(t)
	count := 0
	fault := errors.New("synthetic adapter fault")
	result, err := applyManagedClaudeProfile(r, func(q ClaudeSettingsRequest, transform func([]byte) ([]byte, error)) (SettingsWrite, error) {
		count++
		if count == 3 {
			return SettingsWrite{}, fault
		}
		return applySettingsJSON(q, transform)
	})
	if !errors.Is(err, fault) || result.Status != "" || !reflect.DeepEqual(result.ChangedPaths, []string{ClaudeGlobalSettings, ClaudeUserSettings}) || !reflect.DeepEqual(result.CompletedPaths, result.ChangedPaths) {
		t.Fatal("partial write metadata hid earlier changes")
	}
	for _, name := range []string{ClaudeGlobalSettings, ClaudeUserSettings} {
		if _, err := os.Stat(filepath.Join(r.Root, name)); err != nil {
			t.Fatal("real earlier write missing")
		}
	}
	for _, name := range []string{ClaudeNativeSettings, ClaudeMachineSettings} {
		if _, err := os.Stat(filepath.Join(r.Root, name)); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("unexpected later write")
		}
	}
}
