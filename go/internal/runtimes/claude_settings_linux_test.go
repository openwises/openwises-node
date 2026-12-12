//go:build linux

package runtimes

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"openwises/platform/internal/claudesettings"
	"openwises/platform/internal/legacybrand"
)

func request(t *testing.T) ClaudeSettingsRequest {
	t.Helper()
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	return ClaudeSettingsRequest{Root: root, RelativePath: ".claude/settings.json", OwnerUID: os.Geteuid(), OwnerGID: os.Getegid(), Mode: claudesettings.ModeNative, Managed: []claudesettings.EnvVar{{Name: "ANTHROPIC_BASE_URL", Value: "https://gateway.example.invalid"}}}
}

func TestApplyClaudeNativeActualWrite(t *testing.T) {
	r := request(t)
	got, err := ApplyClaudeSettings(r)
	if err != nil || !got.Changed || got.Status != "configured_only" {
		t.Fatalf("first write: %+v %v", got, err)
	}
	p := filepath.Join(r.Root, r.RelativePath)
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	var value map[string]any
	if json.Unmarshal(b, &value) != nil {
		t.Fatal("invalid written JSON")
	}
	if value["env"].(map[string]any)["ANTHROPIC_BASE_URL"] != r.Managed[0].Value {
		t.Fatal("managed value missing")
	}
	info, _ := os.Stat(p)
	if info.Mode().Perm() != 0600 {
		t.Fatal("settings not private")
	}
	info, _ = os.Stat(filepath.Dir(p))
	if info.Mode().Perm() != 0700 {
		t.Fatal("parent not private")
	}
	lockInfo, lockErr := os.Stat(filepath.Join(r.Root, ".openwises-runtime-settings.lock"))
	if lockErr != nil || lockInfo.Mode().Perm() != 0600 {
		t.Fatal("new OpenWises private lock missing or nonprivate")
	}
	if _, e := os.Stat(filepath.Join(r.Root, "."+legacybrand.Word+"-runtime-settings.lock")); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("unexpected legacy private candidate lock")
	}
	entries, e := os.ReadDir(filepath.Dir(p))
	if e != nil {
		t.Fatal(e)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".openwises-settings-") || strings.HasPrefix(entry.Name(), "."+legacybrand.Word+"-settings-") {
			t.Fatal("temporary settings file remained")
		}
	}
	got, err = ApplyClaudeSettings(r)
	if err != nil || got.Changed {
		t.Fatal("same input is not idempotent")
	}
}

func TestApplyClaudePreservesSettingsAndOtherToken(t *testing.T) {
	r := request(t)
	r.RelativePath = "settings.json"
	before := `{"extensions.autoUpdate":true,"theme":"dark","env":{"OTHER":"keep","ANTHROPIC_AUTH_TOKEN":"synthetic-old"}}`
	if err := os.WriteFile(filepath.Join(r.Root, r.RelativePath), []byte(before), 0600); err != nil {
		t.Fatal(err)
	}
	r.Managed = []claudesettings.EnvVar{{Name: "ANTHROPIC_API_KEY", Value: "synthetic-only"}}
	if _, err := ApplyClaudeSettings(r); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(r.Root, r.RelativePath))
	var v map[string]any
	json.Unmarshal(b, &v)
	env := v["env"].(map[string]any)
	if v["extensions.autoUpdate"] != true || v["theme"] != "dark" || env["OTHER"] != "keep" || env["ANTHROPIC_API_KEY"] != "synthetic-only" {
		t.Fatal("unrelated settings or managed value lost")
	}
	if _, ok := env["ANTHROPIC_AUTH_TOKEN"]; ok {
		t.Fatal("obsolete managed token remained")
	}
}

func TestApplyClaudeExtensionActualMerge(t *testing.T) {
	r := request(t)
	r.RelativePath = "User/settings.json"
	r.Mode = claudesettings.ModeExtension
	if err := os.Mkdir(filepath.Join(r.Root, "User"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(r.Root, r.RelativePath), []byte(`{"editor.fontSize":15,"claudeCode.environmentVariables":[{"name":"OTHER","value":"keep"}]}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := ApplyClaudeSettings(r); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(r.Root, r.RelativePath))
	var v map[string]any
	json.Unmarshal(b, &v)
	if v["editor.fontSize"] != float64(15) || v["claudeCode.disableLoginPrompt"] != true || len(v["claudeCode.environmentVariables"].([]any)) != 2 {
		t.Fatal("extension merge failed")
	}
}

func TestApplyClaudeRefusalsKeepOriginal(t *testing.T) {
	t.Run("malformed", func(t *testing.T) {
		r := request(t)
		r.RelativePath = "settings.json"
		p := filepath.Join(r.Root, r.RelativePath)
		before := []byte(`{"x":1,"x":2}`)
		os.WriteFile(p, before, 0600)
		if _, err := ApplyClaudeSettings(r); !errors.Is(err, claudesettings.ErrMalformedSettings) {
			t.Fatal("malformed settings accepted")
		}
		after, _ := os.ReadFile(p)
		if string(after) != string(before) {
			t.Fatal("refusal changed original")
		}
	})
	t.Run("symlinkFile", func(t *testing.T) {
		r := request(t)
		r.RelativePath = "settings.json"
		outside := filepath.Join(t.TempDir(), "outside")
		os.WriteFile(outside, []byte(`{}`), 0600)
		os.Symlink(outside, filepath.Join(r.Root, r.RelativePath))
		if _, err := ApplyClaudeSettings(r); err == nil {
			t.Fatal("symlink file accepted")
		}
		b, _ := os.ReadFile(outside)
		if string(b) != `{}` {
			t.Fatal("outside file changed")
		}
	})
	t.Run("symlinkParent", func(t *testing.T) {
		r := request(t)
		os.Symlink(t.TempDir(), filepath.Join(r.Root, ".claude"))
		if _, err := ApplyClaudeSettings(r); err == nil {
			t.Fatal("symlink directory accepted")
		}
	})
	t.Run("hardlink", func(t *testing.T) {
		r := request(t)
		r.RelativePath = "settings.json"
		p := filepath.Join(r.Root, r.RelativePath)
		os.WriteFile(p, []byte(`{}`), 0600)
		os.Link(p, filepath.Join(r.Root, "other"))
		if _, err := ApplyClaudeSettings(r); !errors.Is(err, ErrSettingsOwnership) {
			t.Fatal("hardlink accepted")
		}
	})
	t.Run("privateMode", func(t *testing.T) {
		r := request(t)
		r.RelativePath = "settings.json"
		os.WriteFile(filepath.Join(r.Root, r.RelativePath), []byte(`{}`), 0644)
		if _, err := ApplyClaudeSettings(r); !errors.Is(err, ErrSettingsOwnership) {
			t.Fatal("public settings accepted")
		}
	})
	t.Run("owner", func(t *testing.T) {
		r := request(t)
		r.OwnerUID++
		if _, err := ApplyClaudeSettings(r); !errors.Is(err, ErrSettingsOwnership) {
			t.Fatal("wrong owner accepted")
		}
	})
	t.Run("traversal", func(t *testing.T) {
		r := request(t)
		r.RelativePath = "../settings.json"
		if _, err := ApplyClaudeSettings(r); !errors.Is(err, ErrSettingsPath) {
			t.Fatal("traversal accepted")
		}
	})
	t.Run("oversize", func(t *testing.T) {
		r := request(t)
		r.RelativePath = "settings.json"
		os.WriteFile(filepath.Join(r.Root, r.RelativePath), []byte(strings.Repeat(" ", MaxSettingsBytes+1)), 0600)
		if _, err := ApplyClaudeSettings(r); !errors.Is(err, ErrSettingsSize) {
			t.Fatal("oversize input accepted")
		}
	})
}

func TestApplyClaudeConcurrentMerges(t *testing.T) {
	r := request(t)
	r.RelativePath = "settings.json"
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for _, name := range []string{"FIRST", "SECOND"} {
		wg.Add(1)
		go func(name string) {
			defer wg.Done()
			q := r
			q.Managed = []claudesettings.EnvVar{{Name: name, Value: "synthetic"}}
			_, err := ApplyClaudeSettings(q)
			errs <- err
		}(name)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	b, _ := os.ReadFile(filepath.Join(r.Root, r.RelativePath))
	var v map[string]any
	json.Unmarshal(b, &v)
	env := v["env"].(map[string]any)
	if env["FIRST"] != "synthetic" || env["SECOND"] != "synthetic" {
		t.Fatal("one concurrent merge was lost")
	}
}
