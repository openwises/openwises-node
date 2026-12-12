//go:build linux

package sharedws

// Root e2e on a throw-away machine only (KVM VM): creates real users and
// groups. Runs when OPENWISES_SHAREDWS_ROOT_E2E=1 and euid 0, else skips.
//
//   - two seats of one account see the same file; the second seat moves no
//     file (no re-upload: the file it sees is the same inode);
//   - a seat of another account cannot read it (EACCES as that user);
//   - restrictive modes (chmod 600, git objects 0444, temp+rename saves,
//     files moved in from /tmp) are healed to group rw;
//   - ending one seat (Detach + userdel --remove) keeps the workspace;
//   - migration merges existing per-seat workspaces, clashes kept as
//     name.seat-<tag> and logged.

import (
	"context"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

type execRunner struct{}

func (execRunner) Run(ctx context.Context, p string, a ...string) ([]byte, error) {
	return exec.CommandContext(ctx, p, a...).CombinedOutput()
}

func mkSeat(t *testing.T, name, tag string) Seat {
	t.Helper()
	if out, e := exec.Command("/usr/sbin/useradd", "-m", "-s", "/bin/bash", name).CombinedOutput(); e != nil {
		t.Fatalf("useradd %s: %v %s", name, e, out)
	}
	t.Cleanup(func() { _ = Detach("/home/" + name); _ = exec.Command("/usr/sbin/userdel", "--remove", name).Run() })
	u, _ := user.Lookup(name)
	uid, _ := strconv.Atoi(u.Uid)
	gid, _ := strconv.Atoi(u.Gid)
	_ = os.Chmod(u.HomeDir, 0700)
	ws := filepath.Join(u.HomeDir, "workspace") // as provisionBootstrap
	_ = os.Mkdir(ws, 0700)
	_ = os.Chown(ws, uid, gid)
	return Seat{SysUser: name, UID: uid, GID: gid, Home: u.HomeDir, Tag: tag}
}

// as runs a shell command as the seat user with umask 007 (agent processes).
func as(t *testing.T, s Seat, cmd string) (string, error) {
	t.Helper()
	out, e := exec.Command("/usr/sbin/runuser", "-u", s.SysUser, "--", "/bin/sh", "-c", "umask 007; cd ~/workspace && "+cmd).CombinedOutput()
	return string(out), e
}

func ino(t *testing.T, p string) uint64 {
	var s syscall.Stat_t
	if e := syscall.Stat(p, &s); e != nil {
		t.Fatal(e)
	}
	return s.Ino
}

func TestRootSharedWorkspaceE2E(t *testing.T) {
	if os.Getenv("OPENWISES_SHAREDWS_ROOT_E2E") != "1" || os.Geteuid() != 0 {
		t.Skip("root e2e: VM only")
	}
	ctx := context.Background()
	var log []string
	fs := &FS{Root: "/var/lib/openwises/ws", Runner: execRunner{}, Log: func(s string) { log = append(log, s) }}
	keyA, _ := Key("cb_" + strings.Repeat("a1", 12))
	keyB, _ := Key("cb_" + strings.Repeat("b2", 12))
	a1 := mkSeat(t, "u_mk_aaaa00000001", "aaaa00")
	a2 := mkSeat(t, "u_mk_aaaa00000002", "aaaa01")
	b1 := mkSeat(t, "u_mk_bbbb00000001", "bbbb00")
	t.Cleanup(func() { _ = fs.Release(ctx, keyA); _ = fs.Release(ctx, keyB) })

	// Existing per-seat workspaces (migration): both seats already hold files.
	if _, e := as(t, a1, "echo one > notes.txt && mkdir -p src && echo a > src/a.go"); e != nil {
		t.Fatal(e)
	}
	if _, e := as(t, a2, "echo two > notes.txt && mkdir -p src && echo b > src/b.go && echo x > only2.txt"); e != nil {
		t.Fatal(e)
	}

	for _, s := range []Seat{a1, a2} {
		if e := fs.Attach(ctx, keyA, s); e != nil {
			t.Fatalf("attach %s: %v", s.SysUser, e)
		}
	}
	if e := fs.Attach(ctx, keyB, b1); e != nil {
		t.Fatal(e)
	}
	// Idempotent (reboot path re-attaches).
	if e := fs.Attach(ctx, keyA, a1); e != nil {
		t.Fatalf("re-attach: %v", e)
	}

	// Migration merged: both notes kept, src merged, clash logged.
	for _, f := range []string{"notes.txt", "notes.txt.seat-aaaa01", "src/a.go", "src/b.go", "only2.txt"} {
		if _, e := os.Stat(filepath.Join(fs.Dir(keyA), f)); e != nil {
			t.Errorf("merge lost %s: %v", f, e)
		}
	}
	if len(log) == 0 || !strings.Contains(strings.Join(log, "\n"), "notes.txt.seat-aaaa01") {
		t.Errorf("clash not logged: %q", log)
	}

	// Same file for both seats, no copy: seat A writes, seat B sees the same inode.
	// Note: the groups of a1/a2 are read at login (runuser), so membership is live.
	if out, e := as(t, a1, "echo shared > up.txt"); e != nil {
		t.Fatal(out, e)
	}
	if out, e := as(t, a2, "cat up.txt"); e != nil || strings.TrimSpace(out) != "shared" {
		t.Fatalf("seat 2 read: %q %v", out, e)
	}
	if ino(t, filepath.Join(a1.Home, "workspace/up.txt")) != ino(t, filepath.Join(a2.Home, "workspace/up.txt")) {
		t.Fatal("two copies")
	}

	// Restrictive modes from agents, then seat B reads and writes.
	steps := "chmod 600 up.txt; " +
		"git init -q repo && cd repo && git -c user.email=t@example.com -c user.name=t commit -q --allow-empty -m x && cd .. && " +
		"echo v1 > ed.txt && echo v2 > .ed.tmp && chmod 600 .ed.tmp && mv .ed.tmp ed.txt && " +
		"echo t > /tmp/moved.$$ && mv /tmp/moved.$$ moved.txt"
	if out, e := as(t, a1, steps); e != nil {
		t.Fatal(out, e)
	}
	if e := fs.Heal(fs.Dir(keyA), gidOf(t, GroupName(keyA))); e != nil {
		t.Fatal(e)
	}
	if out, e := as(t, a2, "cat up.txt ed.txt moved.txt >/dev/null && echo more >> up.txt && echo more >> ed.txt && cd repo && git -c safe.directory='*' -c user.email=t@example.com -c user.name=t commit -q --allow-empty -m y && git -c safe.directory='*' log --oneline | wc -l"); e != nil || strings.TrimSpace(out) != "2" {
		t.Fatalf("seat 2 after restrictive modes: %q %v", out, e)
	}

	// Another account: no read, no listing.
	if out, e := exec.Command("/usr/sbin/runuser", "-u", b1.SysUser, "--", "cat", filepath.Join(fs.Dir(keyA), "up.txt")).CombinedOutput(); e == nil {
		t.Fatalf("other account read: %q", out)
	}
	if out, e := exec.Command("/usr/sbin/runuser", "-u", b1.SysUser, "--", "ls", fs.Dir(keyA)).CombinedOutput(); e == nil {
		t.Fatalf("other account listed: %q", out)
	}
	// and its own workspace is its own
	if out, e := as(t, b1, "ls"); e != nil || strings.Contains(out, "up.txt") {
		t.Fatalf("b1 sees: %q %v", out, e)
	}

	// Owner check accepts the shared shape for members only.
	var st syscall.Stat_t
	_ = syscall.Stat(filepath.Join(a1.Home, "workspace"), &st)
	if !WorkspaceOK(&st, uint32(a1.UID)) || WorkspaceOK(&st, uint32(b1.UID)) {
		t.Fatal("WorkspaceOK")
	}

	// Ending seat 1: Detach before userdel --remove keeps the shared files.
	if e := Detach(a1.Home); e != nil {
		t.Fatal(e)
	}
	if out, e := exec.Command("/usr/sbin/userdel", "--remove", a1.SysUser).CombinedOutput(); e != nil {
		t.Fatal(e, string(out))
	}
	if out, e := as(t, a2, "cat up.txt"); e != nil || !strings.Contains(out, "shared") {
		t.Fatalf("workspace gone with seat 1: %q %v", out, e)
	}
}

func gidOf(t *testing.T, name string) int {
	g, e := lookupGID(name)
	if e != nil {
		t.Fatal(e)
	}
	return g
}

func TestKey(t *testing.T) {
	k, e := Key("cb_" + strings.Repeat("0", 24))
	if e != nil || len(k) != 12 {
		t.Fatal(k, e)
	}
	for _, bad := range []string{"", "cb_x", "a@b.c", "cb_" + strings.Repeat("0", 25), "../cb_000"} {
		if _, e := Key(bad); e == nil {
			t.Error(bad)
		}
	}
}
