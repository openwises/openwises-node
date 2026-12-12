//go:build linux

package ide

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestEnsureUserTmpdir(t *testing.T) {
	dir := t.TempDir()
	os.Chmod(dir, 0o700)
	home := ManagedHome{Path: dir, UID: os.Getuid(), GID: os.Getgid()}
	debian := "# ~/.bashrc\ncase $- in\n    *i*) ;;\n      *) return;;\nesac\nalias ll='ls -l'\n"
	os.WriteFile(filepath.Join(dir, ".bashrc"), []byte(debian), 0o644)
	if ch, err := EnsureUserTmpdir(home); err != nil || !ch {
		t.Fatalf("first: %v %v", ch, err)
	}
	b, _ := os.ReadFile(filepath.Join(dir, ".bashrc"))
	if !strings.HasPrefix(string(b), tmpdirLine) || !strings.HasSuffix(string(b), debian) {
		t.Fatalf("bashrc:\n%s", b)
	}
	if st, err := os.Stat(filepath.Join(dir, ".cache", "tmp")); err != nil || st.Mode().Perm() != 0o700 {
		t.Fatalf("tmp dir: %v %v", st, err)
	}
	// idempotent
	if ch, err := EnsureUserTmpdir(home); err != nil || ch {
		t.Fatalf("second: %v %v", ch, err)
	}
	// a non-interactive bash (as sshd / VS Code Remote start it) gets TMPDIR
	if _, lookErr := exec.LookPath("bash"); lookErr == nil {
		cmd := exec.Command("bash", "-c", ". \"$HOME/.bashrc\"; printf %s \"$TMPDIR\"")
		cmd.Env = []string{"HOME=" + dir, "PATH=/usr/bin:/bin"}
		out, err := cmd.CombinedOutput()
		if err != nil || string(out) != filepath.Join(dir, ".cache", "tmp") {
			t.Fatalf("non-interactive bash TMPDIR %q %v", out, err)
		}
	}
	// the user's own TMPDIR is never touched
	own := "export TMPDIR=/data/mytmp\n"
	os.WriteFile(filepath.Join(dir, ".bashrc"), []byte(own), 0o644)
	if ch, err := EnsureUserTmpdir(home); err != nil || ch {
		t.Fatalf("user's own: %v %v", ch, err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, ".bashrc")); string(b) != own {
		t.Fatal("user's TMPDIR changed")
	}
	// no ~/.bashrc yet: created with the line
	os.Remove(filepath.Join(dir, ".bashrc"))
	if ch, err := EnsureUserTmpdir(home); err != nil || !ch {
		t.Fatalf("missing bashrc: %v %v", ch, err)
	}
	// a symlinked ~/.bashrc is refused
	os.Remove(filepath.Join(dir, ".bashrc"))
	os.Symlink("/etc/passwd", filepath.Join(dir, ".bashrc"))
	if _, err := EnsureUserTmpdir(home); err == nil {
		t.Fatal("followed a symlinked .bashrc")
	}
}
