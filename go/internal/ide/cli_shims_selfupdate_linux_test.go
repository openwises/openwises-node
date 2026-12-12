package ide

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Claude Code's self-update turns ~/.local/bin/claude into a link into
// ~/.local/share/claude/versions; the pinned shim is restored. A user's own
// file is still left alone.
func TestClaudeShimRestoredAfterSelfUpdate(t *testing.T) {
	home := t.TempDir()
	bin := filepath.Join(home, ".local", "bin")
	if e := os.MkdirAll(bin, 0o755); e != nil {
		t.Fatal(e)
	}
	ver := filepath.Join(home, ".local", "share", "claude", "versions", "9.9.9")
	os.MkdirAll(filepath.Dir(ver), 0o755)
	os.WriteFile(ver, []byte("native"), 0o755)
	if e := os.Symlink(ver, filepath.Join(bin, "claude")); e != nil {
		t.Fatal(e)
	}
	d, e := os.Open(bin)
	if e != nil {
		t.Fatal(e)
	}
	defer d.Close()
	if !claudeSelfInstalled(d) {
		t.Fatal("self-installed link not recognised")
	}
	h := ManagedHome{Path: home, UID: os.Getuid(), GID: os.Getgid()}
	if e := writeShim(d, "claude", claudeShim, h); e != nil {
		t.Fatal(e)
	}
	b, e := os.ReadFile(filepath.Join(bin, "claude"))
	if e != nil || !strings.Contains(string(b), "DISABLE_AUTOUPDATER=1") {
		t.Fatal("shim not restored", e)
	}
	if _, e := os.Stat(ver); e != nil {
		t.Fatal("installed version must not be deleted")
	}
	os.Remove(filepath.Join(bin, "claude"))
	os.Symlink("/usr/bin/true", filepath.Join(bin, "claude"))
	if claudeSelfInstalled(d) {
		t.Fatal("foreign link treated as Claude self-install")
	}
}
