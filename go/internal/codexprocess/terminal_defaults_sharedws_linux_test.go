//go:build linux

package codexprocess

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

// The terminal defaults step opens ~/workspace like every other codexprocess caller: the seat's own
// directory or the account workspace (node 1.0.28+, root 2770 owa_ group). Before, it used the
// owner-only check and every terminal Codex launch failed on nodes with account workspaces.
func TestTerminalDefaultsOpenWorkspaceAcceptsAccountWorkspace(t *testing.T) {
	src, err := os.ReadFile("terminal_defaults_linux.go")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(src), `openAt(root, []string{"workspace"}`) || !strings.Contains(string(src), "openWorkspace(root, account.uid)") {
		t.Fatal("refreshTerminalDefaults must open ~/workspace with openWorkspace (shared account workspace)")
	}
	// The only other direct owner-checked open of ~/workspace is openWorkspace's own first try.
	files, _ := filepath.Glob("*.go")
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") || f == "installation_linux.go" {
			continue
		}
		b, _ := os.ReadFile(f)
		if strings.Contains(string(b), `openAt(root, []string{"workspace"}`) {
			t.Fatalf("%s opens ~/workspace with the owner-only check", f)
		}
	}
}

// Root only (KVM VM, or CI as root with OPENWISES_SHAREDWS_ROOT_E2E=1): a real seat user, a real
// owa_ group and a root:owa_ 2770 ~/workspace are accepted; a seat outside the group is refused.
func TestOpenWorkspaceSharedRoot(t *testing.T) {
	if os.Geteuid() != 0 || os.Getenv("OPENWISES_SHAREDWS_ROOT_E2E") != "1" {
		t.Skip("root e2e only")
	}
	run := func(a ...string) {
		if out, e := exec.Command(a[0], a[1:]...).CombinedOutput(); e != nil {
			t.Fatalf("%v: %v %s", a, e, out)
		}
	}
	key := "0a1b2c3d4e5f"
	group, member, other := "owa_"+key, "u_mk_cxsw1aa1aa1a", "u_mk_cxsw2bb2bb2b"
	run("/usr/sbin/groupadd", group)
	t.Cleanup(func() { _ = exec.Command("/usr/sbin/groupdel", group).Run() })
	for _, u := range []string{member, other} {
		run("/usr/sbin/useradd", "-m", "-s", "/bin/sh", u)
		name := u
		t.Cleanup(func() { _ = exec.Command("/usr/sbin/userdel", "--remove", name).Run() })
	}
	run("/usr/sbin/usermod", "-aG", group, member)
	idOf := func(args ...string) int {
		out, _ := exec.Command(args[0], args[1:]...).Output()
		n, _ := strconv.Atoi(strings.TrimSpace(string(out)))
		return n
	}
	gidOut, _ := exec.Command("/usr/bin/getent", "group", group).Output()
	parts := strings.Split(strings.TrimSpace(string(gidOut)), ":")
	if len(parts) < 3 {
		t.Fatalf("group %s: %q", group, gidOut)
	}
	gid, _ := strconv.Atoi(parts[2])
	for _, u := range []string{member, other} {
		uid := uint32(idOf("/usr/bin/id", "-u", u))
		home := "/home/" + u
		_ = os.Chmod(home, 0700)
		ws := filepath.Join(home, "workspace")
		if err := os.Mkdir(ws, 0770); err != nil {
			t.Fatal(err)
		}
		if err := os.Chown(ws, 0, gid); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(ws, os.ModeSetgid|0770); err != nil {
			t.Fatal(err)
		}
		root, err := openHome(home, uid)
		if err != nil {
			t.Fatalf("openHome %s: %v", u, err)
		}
		f, err := openWorkspace(root, uid)
		root.Close()
		if u == member {
			if err != nil {
				t.Fatalf("member: the account workspace was refused: %v", err)
			}
			var st syscall.Stat_t
			_ = syscall.Fstat(int(f.Fd()), &st)
			f.Close()
			if st.Uid != 0 || st.Mode&07777 != 02770 {
				t.Fatalf("not the shared workspace: %o", st.Mode)
			}
		} else if err == nil {
			f.Close()
			t.Fatal("a seat outside the group opened another account's workspace")
		}
	}
}
