//go:build linux

package accthome

import (
	"context"
	"os"
	"os/exec"
	"os/user"
	"strconv"
	"syscall"
	"testing"
)

type execRunner struct{}

func (execRunner) Run(ctx context.Context, p string, a ...string) ([]byte, error) {
	return exec.CommandContext(ctx, p, a...).CombinedOutput()
}

// Real /etc/passwd, real usermod, a seat with a running process (the case
// usermod refuses). Only inside a throwaway container:
// OPENWISES_ACCTHOME_REAL=1 (it creates and deletes a Linux user).
func TestRealPasswdHomeOfABusySeat(t *testing.T) {
	if os.Getenv("OPENWISES_ACCTHOME_REAL") != "1" || os.Geteuid() != 0 {
		t.Skip("set OPENWISES_ACCTHOME_REAL=1 in a throwaway container")
	}
	const name = "u_mk_eeeeeeeeeeee"
	_ = exec.Command("/usr/sbin/userdel", "--remove", name).Run()
	if out, e := exec.Command("/usr/sbin/useradd", "-m", "-s", "/bin/bash", name).CombinedOutput(); e != nil {
		t.Fatalf("useradd: %v %s", e, out)
	}
	defer exec.Command("/usr/sbin/userdel", "--remove", name).Run()
	u, e := user.Lookup(name)
	must(t, e)
	uid, _ := strconv.Atoi(u.Uid)
	gid, _ := strconv.Atoi(u.Gid)
	sleep := exec.Command("/bin/sleep", "600")
	sleep.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}}
	must(t, sleep.Start())
	defer sleep.Process.Kill()
	// usermod alone refuses a user with processes
	if out, e := exec.Command("/usr/sbin/usermod", "--home", "/home/owah_0123456789ab", name).CombinedOutput(); e == nil {
		t.Logf("usermod accepted a busy user here: %s", out)
	} else {
		t.Logf("usermod refused the busy user (expected): %v", e)
	}
	must(t, SetPasswdHome(context.Background(), execRunner{}, "/etc/passwd", name, "/home/owah_0123456789ab"))
	out, e := exec.Command("/usr/bin/getent", "passwd", name).Output()
	must(t, e)
	if got := string(out); len(got) == 0 || !contains(got, ":/home/owah_0123456789ab:/bin/bash") {
		t.Fatalf("passwd entry: %s", got)
	}
	if info, _ := os.Stat("/etc/passwd"); info.Mode().Perm() != 0644 {
		t.Fatalf("passwd mode %v", info.Mode())
	}
	// the tools still accept the file
	if out, e := exec.Command("/usr/sbin/pwck", "-r", "-q").CombinedOutput(); e != nil {
		t.Logf("pwck: %v %s", e, out) // the missing home directory is reported; informative
	}
	if e := exec.Command("/usr/bin/id", name).Run(); e != nil {
		t.Fatal("id fails after the edit")
	}
	// the fallback itself (the locked edit), against the real file
	must(t, editPasswdHome("/etc/passwd", name, "/home/"+name+OwnSuffix))
	out, e = exec.Command("/usr/bin/getent", "passwd", name).Output()
	must(t, e)
	if !contains(string(out), ":/home/"+name+OwnSuffix+":/bin/bash") {
		t.Fatalf("passwd entry after the locked edit: %s", out)
	}
	if out, e := exec.Command("/usr/sbin/usermod", "--comment", "still-valid", name).CombinedOutput(); e != nil {
		t.Fatalf("usermod no longer accepts the file: %v %s", e, out)
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
