//go:build linux

package ide

import (
	"os"
	"path/filepath"
	"testing"
)

func TestEnsureCLIShims(t *testing.T) {
	dir := t.TempDir()
	_ = os.Chmod(dir, 0o700)
	home := ManagedHome{Path: dir, UID: os.Getuid(), GID: os.Getgid()}
	if err := EnsureCLIShims(home); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{"claude": claudeShim, "codex": codexShim} {
		p := filepath.Join(dir, ".local/bin", name)
		b, err := os.ReadFile(p)
		info, _ := os.Stat(p)
		if err != nil || string(b) != body || info.Mode().Perm() != 0o755 {
			t.Fatal(name, err)
		}
	}
	own := filepath.Join(dir, ".local/bin/claude")
	if err := os.WriteFile(own, []byte("#!/bin/sh\necho mine\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := EnsureCLIShims(home); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(own); string(b) != "#!/bin/sh\necho mine\n" {
		t.Fatal("user's own claude command replaced")
	}
}

func TestCodexManagedShimUpgradePreservesCustomCommand(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	home := ManagedHome{Path: dir, UID: os.Getuid(), GID: os.Getgid()}
	if err := EnsureCLIShims(home); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, ".local/bin/codex")
	legacy := "#!/bin/sh\n# OpenWises: Codex CLI through the scoped launcher\nexec \"$HOME/.codex/openwises/launcher.py\" \"$@\"\n"
	if err := os.WriteFile(path, []byte(legacy), 0755); err != nil {
		t.Fatal(err)
	}
	if err := EnsureCLIShims(home); err != nil {
		t.Fatal(err)
	}
	if raw, err := os.ReadFile(path); err != nil || string(raw) != codexShim {
		t.Fatal("managed legacy shim did not upgrade", err)
	}
	custom := "#!/bin/sh\necho personal-command\n"
	if err := os.WriteFile(path, []byte(custom), 0755); err != nil {
		t.Fatal(err)
	}
	if err := EnsureCLIShims(home); err != nil {
		t.Fatal(err)
	}
	if raw, err := os.ReadFile(path); err != nil || string(raw) != custom {
		t.Fatal("personal Codex command changed", err)
	}
}
