//go:build linux

package ops

import (
	"context"
	"database/sql"
	"os"
	osexec "os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"testing"
	"time"

	_ "modernc.org/sqlite"
	"openwises/platform/internal/accthome"
	"openwises/platform/internal/sharedws"
)

// The worker's own path with nothing faked: real useradd/usermod/userdel,
// real /etc/passwd and /home, the real account lookup. Only inside a
// throwaway container: OPENWISES_ACCTHOME_REAL=1 (it creates Linux users).
func TestRealAccountHomeSeatChange(t *testing.T) {
	if os.Getenv("OPENWISES_ACCTHOME_REAL") != "1" || os.Geteuid() != 0 {
		t.Skip("set OPENWISES_ACCTHOME_REAL=1 in a throwaway container")
	}
	sh := func(script string) string {
		out, e := osexec.Command("/bin/sh", "-c", script).CombinedOutput()
		if e != nil {
			t.Fatalf("%s: %v %s", script, e, out)
		}
		return strings.TrimSpace(string(out))
	}
	as := func(name, script string) (string, error) {
		cmd := osexec.Command("/usr/bin/setpriv", "--reuid="+name, "--regid="+name, "--init-groups", "/bin/sh", "-c", script)
		if u, e := user.Lookup(name); e == nil {
			cmd.Env = []string{"HOME=" + u.HomeDir, "PATH=/usr/bin:/bin"}
		}
		out, e := cmd.CombinedOutput()
		return strings.TrimSpace(string(out)), e
	}
	db, e := sql.Open("sqlite", filepath.Join(t.TempDir(), "h.db"))
	if e != nil {
		t.Fatal(e)
	}
	db.SetMaxOpenConns(1)
	defer db.Close()
	const refA, refB = "cb_0123456789abcdef01234567", "cb_89abcdef0123456789abcdef"
	if _, e = db.Exec(`CREATE TABLE users(id INTEGER PRIMARY KEY,username TEXT,status TEXT,expires_at INTEGER);
CREATE TABLE market_seats(seat_ref TEXT PRIMARY KEY,buyer_ref TEXT,user_id INTEGER,secret TEXT,created_at INTEGER);
INSERT INTO users VALUES(1,'mk_aaaaaaaaaaaa','active',9999999999),(2,'mk_bbbbbbbbbbbb','active',9999999999),(3,'mk_cccccccccccc','active',9999999999);`); e != nil {
		t.Fatal(e)
	}
	if _, e = db.Exec(`INSERT INTO market_seats VALUES('s1',?,1,'x',100),('s3',?,3,'x',150)`, refA, refB); e != nil {
		t.Fatal(e)
	}
	a, b, c := "u_mk_aaaaaaaaaaaa", "u_mk_bbbbbbbbbbbb", "u_mk_cccccccccccc"
	for _, n := range []string{a, c} {
		sh("useradd -m -s /bin/bash " + n + " && chmod 700 /home/" + n)
	}
	// seat A works: a key, a tool, history, a Claude project; a process of the seat keeps running
	if out, e := as(a, `umask 077; cd ~ && mkdir -p .ssh tools/bin .claude/projects/-home-`+strings.ReplaceAll(a, "_", "-")+`-workspace-p workspace && echo PRIVKEY > .ssh/id_ed25519 && echo desk-a > .ssh/authorized_keys && printf '#!/bin/sh\necho tool-ok\n' > tools/bin/t && chmod 755 tools/bin/t && echo hist > .bash_history && echo '{}' > .claude/projects/-home-`+strings.ReplaceAll(a, "_", "-")+`-workspace-p/s.jsonl`); e != nil {
		t.Fatalf("seat A files: %v %s", e, out)
	}
	busy := osexec.Command("/usr/bin/setpriv", "--reuid="+a, "--regid="+a, "--init-groups", "/bin/sh", "-c", "cd /home/"+a+" && exec sleep 600")
	if e = busy.Start(); e != nil {
		t.Fatal(e)
	}
	defer busy.Process.Kill()
	time.Sleep(300 * time.Millisecond)
	ctx := context.Background()
	w := NewAccountLocker(db, nil)
	keyA, _ := sharedws.Key(refA)
	dirA := "/home/" + accthome.Prefix + keyA
	// update: adoption while the seat is live
	r, e := w.AttachAccountHome(ctx, 1, "mk_aaaaaaaaaaaa", func(s string) { t.Log(s) })
	if e != nil || !r.Adopted {
		t.Fatalf("adopt: %+v %v", r.Result, e)
	}
	if u, _ := user.Lookup(a); u.HomeDir != dirA {
		t.Fatalf("passwd home of the live seat: %s", u.HomeDir)
	}
	if out, e := as(a, `cd ~ && pwd -P && cat /home/`+a+`/.ssh/id_ed25519 && ~/tools/bin/t && ls .claude/projects/-home-owah-`+keyA+`-workspace-p/s.jsonl`); e != nil || !strings.Contains(out, dirA) || !strings.Contains(out, "PRIVKEY") || !strings.Contains(out, "tool-ok") {
		t.Fatalf("seat A after adoption: %v %s", e, out)
	}
	if _, e = w.AttachAccountHome(ctx, 3, "mk_cccccccccccc", nil); e != nil {
		t.Fatal(e)
	}
	// seat B is granted to the same account while seat A is still live, then A is revoked
	sh("useradd -m -s /bin/bash " + b + " && chmod 700 /home/" + b + " && install -d -o " + b + " -g " + b + " -m 700 /home/" + b + "/.ssh && echo desk-b > /home/" + b + "/.ssh/authorized_keys && chown " + b + ": /home/" + b + "/.ssh/authorized_keys")
	if _, e = db.Exec(`INSERT INTO market_seats VALUES('s2',?,2,'x',200)`, refA); e != nil {
		t.Fatal(e)
	}
	r, e = w.AttachAccountHome(ctx, 2, "mk_bbbbbbbbbbbb", func(s string) { t.Log(s) })
	if e != nil || !r.Carried {
		t.Fatalf("handover: %+v %v", r.Result, e)
	}
	out, e := as(b, `cd ~ && pwd -P && cat .ssh/id_ed25519 .ssh/authorized_keys .bash_history && ~/tools/bin/t && stat -c '%U %a' . .ssh/id_ed25519 && ls .claude/projects/-home-owah-`+keyA+`-workspace-p/s.jsonl && cat .openwises/environment.json && grep -c 'moved with the account' .claude/CLAUDE.md`)
	if e != nil || !strings.Contains(out, dirA) || !strings.Contains(out, "PRIVKEY") || !strings.Contains(out, "desk-b") || strings.Contains(out, "desk-a") || !strings.Contains(out, "tool-ok") || !strings.Contains(out, b+" 700") || !strings.Contains(out, b+" 600") {
		t.Fatalf("seat B: %v %s", e, out)
	}
	// the old seat (still with a process) and the other account are locked out
	for _, n := range []string{a, c} {
		if out, e := as(n, "ls "+dirA+" || cat "+dirA+"/.ssh/id_ed25519"); e == nil {
			t.Fatalf("%s reads the account home: %s", n, out)
		}
	}
	ua, _ := user.Lookup(a)
	if ua.HomeDir != "/home/"+a+".own" || sh("cat "+ua.HomeDir+"/.ssh/authorized_keys") != "desk-a" {
		t.Fatalf("old seat home: %s", ua.HomeDir)
	}
	// old seat ends and is deleted after its retention: the account home stays
	now := time.Unix(1_800_000_000, 0)
	old := now.Unix() - SeatRetentionSeconds - 10
	if _, e = db.Exec(`UPDATE users SET status='expired', expires_at=? WHERE id=1`, old); e != nil {
		t.Fatal(e)
	}
	res, e := w.DeleteSeatAccount(ctx, 1, "mk_aaaaaaaaaaaa", func() time.Time { return now })
	if e != nil || !res.Complete {
		t.Fatalf("delete old seat: %+v %v", res, e)
	}
	if out, e := as(b, "cat ~/.ssh/id_ed25519 && cat /home/"+a+"/.bash_history"); e != nil || !strings.Contains(out, "PRIVKEY") || !strings.Contains(out, "hist") {
		t.Fatalf("after deleting the old seat: %v %s", e, out)
	}
	// the holder is the account's last seat: deleting it removes the account home, never another account's
	if _, e = db.Exec(`UPDATE users SET status='expired', expires_at=? WHERE id=2`, old); e != nil {
		t.Fatal(e)
	}
	res, e = w.DeleteSeatAccount(ctx, 2, "mk_bbbbbbbbbbbb", func() time.Time { return now })
	if e != nil || !res.Complete {
		t.Fatalf("delete holder: %+v %v", res, e)
	}
	left := sh("ls -A /home | tr '\n' ' '")
	keyB, _ := sharedws.Key(refB)
	if left != "owah_"+keyB+" "+c {
		t.Fatalf("/home after both deletes: %q", left)
	}
}
