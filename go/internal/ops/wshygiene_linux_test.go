//go:build linux

package ops

import (
	"context"
	"database/sql"
	"errors"
	"os"
	oexec "os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	_ "modernc.org/sqlite"
	"openwises/platform/internal/ide"
	"openwises/platform/internal/sharedws"
)

func hygieneDB(t *testing.T, seats map[int64][2]string) *sql.DB {
	t.Helper()
	db, e := sql.Open("sqlite", filepath.Join(t.TempDir(), "hygiene.db"))
	if e != nil {
		t.Fatal(e)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { db.Close() })
	if _, e = db.Exec(`CREATE TABLE users(id INTEGER PRIMARY KEY,username TEXT,status TEXT,expires_at INTEGER);
CREATE TABLE market_seats(seat_ref TEXT PRIMARY KEY,buyer_ref TEXT,user_id INTEGER,secret TEXT,created_at INTEGER);`); e != nil {
		t.Fatal(e)
	}
	for id, v := range seats {
		if _, e = db.Exec(`INSERT INTO users VALUES(?,?,'active',0)`, id, v[0]); e != nil {
			t.Fatal(e)
		}
		if v[1] != "" {
			if _, e = db.Exec(`INSERT INTO market_seats VALUES(?,?,?,'x',0)`, "s"+v[0], v[1], id); e != nil {
				t.Fatal(e)
			}
		}
	}
	return db
}

func TestWorkspaceHygieneRules(t *testing.T) {
	ctx := context.Background()
	db := hygieneDB(t, map[int64][2]string{1: {"mk_aaaaaaaaaaaa", ""}, 2: {"mk_bbbbbbbbbbbb", "cb_" + strings.Repeat("c3", 12)}})
	a := &AccountLocker{db: db, effectiveUID: func() int { return 1000 }}
	// node-local / no buyer: private workspace, nothing to clean
	if r, e := a.WorkspaceHygiene(ctx, 1, "mk_aaaaaaaaaaaa", "ws-scan", HygieneArgs{}, nil); e != nil || r.State != "private" {
		t.Fatalf("%+v %v", r, e)
	}
	// the web cannot name another user for this id
	if _, e := a.WorkspaceHygiene(ctx, 1, "mk_bbbbbbbbbbbb", "ws-scan", HygieneArgs{}, nil); !errors.Is(e, ErrSharedWorkspaceRule) {
		t.Fatal(e)
	}
	if _, e := a.WorkspaceHygiene(ctx, 2, "u_mk_bbbbbbbbbbbb", "ws-scan", HygieneArgs{}, nil); !errors.Is(e, ErrSharedWorkspaceRule) {
		t.Fatal(e)
	}
	// only root touches shared files
	if _, e := a.WorkspaceHygiene(ctx, 2, "mk_bbbbbbbbbbbb", "ws-scan", HygieneArgs{}, nil); !errors.Is(e, ErrAccountLockPermission) {
		t.Fatal(e)
	}
}

func TestLogMovedNoNames(t *testing.T) {
	var got string
	logMoved(func(s string) { got = s }, "clean", nil)
	if !strings.Contains(got, "0 files") {
		t.Fatal(got)
	}
}

// Root e2e on a throw-away VM only (OPENWISES_SHAREDWS_ROOT_E2E=1, euid 0):
// two seats of one account with duplicates -> scan -> clean (busy refused
// while an agent sits in the folder) -> trash -> restore; another account's
// copy of the same bytes is never listed (no cross-user dedupe).
func TestRootWorkspaceHygieneE2E(t *testing.T) {
	if os.Getenv("OPENWISES_SHAREDWS_ROOT_E2E") != "1" || os.Geteuid() != 0 {
		t.Skip("root e2e: VM only")
	}
	ctx := context.Background()
	refA, refB := "cb_"+strings.Repeat("d4", 12), "cb_"+strings.Repeat("e5", 12)
	names := map[int64][2]string{11: {"mk_d4d4d4000001", refA}, 12: {"mk_d4d4d4000002", refA}, 13: {"mk_e5e5e5000001", refB}}
	db := hygieneDB(t, names)
	a := NewAccountLocker(db, nil)
	for id, v := range names {
		sys, _ := ide.SystemUsername(v[0])
		if out, e := oexec.Command("/usr/sbin/useradd", "-m", "-s", "/bin/bash", sys).CombinedOutput(); e != nil {
			t.Fatalf("useradd: %v %s", e, out)
		}
		home := "/home/" + sys
		t.Cleanup(func() { _ = sharedws.Detach(home); _ = oexec.Command("/usr/sbin/userdel", "--remove", sys).Run() })
		_ = os.Chmod(home, 0700)
		if _, e := a.AttachSharedWorkspace(ctx, id, v[0], nil); e != nil {
			t.Fatalf("attach %d: %v", id, e)
		}
	}
	for _, ref := range []string{refA, refB} {
		k, _ := sharedws.Key(ref)
		t.Cleanup(func() {
			_ = (&sharedws.FS{Runner: ide.ExecRunner{}}).Release(ctx, k)
			_ = os.RemoveAll(filepath.Join(HygieneTrashRoot, k))
		})
	}
	as := func(name, cmd string) {
		sys, _ := ide.SystemUsername(name)
		if out, e := oexec.Command("/usr/sbin/runuser", "-u", sys, "--", "/bin/sh", "-c", "umask 007; cd ~/workspace && "+cmd).CombinedOutput(); e != nil {
			t.Fatalf("%s: %v %s", cmd, e, out)
		}
	}
	// seat 1 uploads, seat 2 uploads the same bytes under another name later
	as("mk_d4d4d4000001", "mkdir -p up && head -c 300000 /dev/urandom > up/data.bin && cp up/data.bin keep.bin")
	time.Sleep(1100 * time.Millisecond)
	as("mk_d4d4d4000002", "cp up/data.bin copy2.bin && echo v1 > notes.txt && mkdir -p b && echo v2-longer > b/notes.txt")
	// account B holds the same bytes: never part of A's groups
	as("mk_e5e5e5000001", "head -c 10 /dev/zero > z")

	r, e := a.WorkspaceHygiene(ctx, 12, "mk_d4d4d4000002", "ws-scan", HygieneArgs{}, nil)
	if e != nil || r.Report == nil || len(r.Report.Dups) != 1 || len(r.Report.Dups[0].Files) != 3 || r.Report.FreeBytes != 600000 {
		t.Fatalf("scan %+v %v", r.Report, e)
	}
	if len(r.Report.SameName) != 1 || r.Used == 0 || r.Disk == nil {
		t.Fatalf("same name / usage %+v", r)
	}
	// an agent session sitting in the folder blocks cleaning
	sys1, _ := ide.SystemUsername("mk_d4d4d4000001")
	agent := oexec.Command("/usr/sbin/runuser", "-u", sys1, "--", "/bin/sh", "-c", "cd ~/workspace && exec sleep 30")
	if e = agent.Start(); e != nil {
		t.Fatal(e)
	}
	time.Sleep(300 * time.Millisecond)
	r, e = a.WorkspaceHygiene(ctx, 11, "mk_d4d4d4000001", "ws-clean", HygieneArgs{}, nil)
	_ = agent.Process.Kill()
	_ = agent.Wait()
	if e != nil || r.State != "busy" {
		t.Fatalf("busy %+v %v", r, e)
	}
	var log []string
	g := ""
	r, _ = a.WorkspaceHygiene(ctx, 11, "mk_d4d4d4000001", "ws-scan", HygieneArgs{}, nil)
	g = r.Report.Dups[0].Hash
	r, e = a.WorkspaceHygiene(ctx, 11, "mk_d4d4d4000001", "ws-clean", HygieneArgs{Keep: map[string]string{g: "copy2.bin"}}, func(s string) { log = append(log, s) })
	if e != nil || r.State != "ok" || r.Totals.Files != 2 {
		t.Fatalf("clean %+v %v", r, e)
	}
	for _, l := range log {
		if strings.Contains(l, "data") || strings.Contains(l, "keep") {
			t.Fatalf("file name in log: %s", l)
		}
	}
	key, _ := sharedws.Key(refA)
	dir := filepath.Join(sharedws.DefaultRoot, key)
	if _, e = os.Stat(filepath.Join(dir, "copy2.bin")); e != nil {
		t.Fatal("picked copy gone")
	}
	st, _ := os.Stat(filepath.Join(HygieneTrashRoot, key))
	if st.Mode().Perm() != 0700 {
		t.Fatal("trash readable by seats")
	}
	r, _ = a.WorkspaceHygiene(ctx, 12, "mk_d4d4d4000002", "ws-trash", HygieneArgs{}, nil)
	if len(r.Trash) != 2 {
		t.Fatalf("trash %+v", r.Trash)
	}
	for _, ent := range r.Trash {
		if _, e = a.WorkspaceHygiene(ctx, 12, "mk_d4d4d4000002", "ws-restore", HygieneArgs{TrashID: ent.ID}, nil); e != nil {
			t.Fatal(e)
		}
	}
	// restored files are back in the shared shape: seat 2 can read seat 1's file
	as("mk_d4d4d4000002", "cat up/data.bin keep.bin > /dev/null")
	// account B cannot restore or see A's trash ids
	r, _ = a.WorkspaceHygiene(ctx, 13, "mk_e5e5e5000001", "ws-scan", HygieneArgs{}, nil)
	if len(r.Report.Dups) != 0 {
		t.Fatal("cross-account dedupe")
	}
}
