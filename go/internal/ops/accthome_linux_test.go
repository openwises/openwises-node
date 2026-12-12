//go:build linux

package ops

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"os/user"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	_ "modernc.org/sqlite"
	"openwises/platform/internal/accthome"
	"openwises/platform/internal/sharedws"
)

// One home per account: the worker picks the newest active seat of the
// buyer account from the DB itself; a replaced seat's successor gets the
// home, another account never does, and deleting seats never removes the
// account home before the account's last seat is gone.
func TestAccountHomeAttachAndDelete(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root (chown to seat uids)")
	}
	base := t.TempDir()
	if e := os.Chmod(base, 0755); e != nil {
		t.Fatal(e)
	}
	homes := filepath.Join(base, "home")
	if e := os.Mkdir(homes, 0755); e != nil {
		t.Fatal(e)
	}
	db, e := sql.Open("sqlite", filepath.Join(base, "h.db"))
	if e != nil {
		t.Fatal(e)
	}
	db.SetMaxOpenConns(1)
	defer db.Close()
	now := time.Unix(1_800_000_000, 0)
	old := now.Unix() - SeatRetentionSeconds - 10
	const refA, refB = "cb_0123456789abcdef01234567", "cb_89abcdef0123456789abcdef"
	if _, e = db.Exec(`CREATE TABLE users(id INTEGER PRIMARY KEY,username TEXT,status TEXT,expires_at INTEGER);
CREATE TABLE market_seats(seat_ref TEXT PRIMARY KEY,buyer_ref TEXT,user_id INTEGER,secret TEXT,created_at INTEGER);
INSERT INTO users VALUES(1,'mk_aaaaaaaaaaaa','active',9999999999),(2,'mk_bbbbbbbbbbbb','active',9999999999),(3,'mk_cccccccccccc','active',9999999999);`); e != nil {
		t.Fatal(e)
	}
	if _, e = db.Exec(`INSERT INTO market_seats VALUES('s1',?,1,'x',100),('s3',?,3,'x',150)`, refA, refB); e != nil {
		t.Fatal(e)
	}
	accounts := map[string]lockAccount{}
	add := func(name string, uid int) {
		h := filepath.Join(homes, name)
		if e := os.Mkdir(h, 0700); e != nil {
			t.Fatal(e)
		}
		if e := os.Lchown(h, uid, uid); e != nil {
			t.Fatal(e)
		}
		accounts[name] = lockAccount{name, h, uid, uid}
	}
	add("u_mk_aaaaaaaaaaaa", 62001)
	add("u_mk_cccccccccccc", 62003)
	accountHomeRoot, accountHomeState = homes, filepath.Join(base, "state")
	accountHomeSetHome = func(_ context.Context, sys, home string) error {
		v, ok := accounts[sys]
		if !ok {
			return errors.New("no user")
		}
		v.home = home
		accounts[sys] = v
		return nil
	}
	defer func() { accountHomeRoot, accountHomeState, accountHomeSetHome = "", "", nil }()
	var calls []string
	a := &AccountLocker{db: db, effectiveUID: func() int { return 0 },
		runner: accountRunFunc(func(_ context.Context, p string, args ...string) ([]byte, error) {
			calls = append(calls, p)
			if p == "/usr/sbin/userdel" {
				name := args[len(args)-1]
				_ = os.RemoveAll(accounts[name].home)
				delete(accounts, name)
			}
			return nil, nil
		}),
		lookup: func(name string) (lockAccount, error) {
			v, ok := accounts[name]
			if !ok {
				return lockAccount{}, user.UnknownUserError(name)
			}
			return v, nil
		}}
	ctx := context.Background()
	keyA, _ := sharedws.Key(refA)
	keyB, _ := sharedws.Key(refB)
	dirA, dirB := filepath.Join(homes, accthome.Prefix+keyA), filepath.Join(homes, accthome.Prefix+keyB)
	mark := filepath.Join(accounts["u_mk_aaaaaaaaaaaa"].home, "marker")
	if e = os.WriteFile(mark, []byte("env"), 0600); e != nil {
		t.Fatal(e)
	}
	_ = os.Lchown(mark, 62001, 62001)

	// an ENDED older seat of the account with its home still on the node is counted, an active one is not
	if _, e = db.Exec(`INSERT INTO users VALUES(8,'mk_dddddddddddd','expired',1),(9,'mk_eeeeeeeeeeee','active',9999999999)`); e != nil {
		t.Fatal(e)
	}
	if _, e = db.Exec(`INSERT INTO market_seats VALUES('s8',?,8,'x',10),('s9',?,9,'x',20)`, refA, refA); e != nil {
		t.Fatal(e)
	}
	add("u_mk_dddddddddddd", 62008)
	add("u_mk_eeeeeeeeeeee", 62009)
	if n := a.endedSeatHomes(ctx, 1); n != 1 {
		t.Fatalf("ended seat homes: %d", n)
	}
	// update: the existing seat's home becomes the account home
	r, e := a.AttachAccountHome(ctx, 1, "mk_aaaaaaaaaaaa", nil)
	if e != nil || !r.Adopted || accounts["u_mk_aaaaaaaaaaaa"].home != dirA {
		t.Fatalf("adopt: %+v %v", r.Result, e)
	}
	if st, _ := a.homeManager(nil).Load(keyA); st == nil || len(st.Missing) != 1 {
		t.Fatalf("the unmerged ended home is not recorded: %+v", st)
	}
	// (the two extra seats leave the node before the rest of the story)
	for _, n := range []string{"u_mk_dddddddddddd", "u_mk_eeeeeeeeeeee"} {
		_ = os.RemoveAll(accounts[n].home)
		delete(accounts, n)
	}
	if _, e = db.Exec(`DELETE FROM market_seats WHERE user_id IN (8,9)`); e != nil {
		t.Fatal(e)
	}
	if r, e = a.AttachAccountHome(ctx, 3, "mk_cccccccccccc", nil); e != nil || !r.Adopted || accounts["u_mk_cccccccccccc"].home != dirB {
		t.Fatalf("other account: %+v %v", r, e)
	}
	// seat 1 is revoked, seat 2 of the same account is granted
	if _, e = db.Exec(`UPDATE users SET status='expired', expires_at=? WHERE id=1`, old); e != nil {
		t.Fatal(e)
	}
	if _, e = db.Exec(`INSERT INTO market_seats VALUES('s2',?,2,'x',200)`, refA); e != nil {
		t.Fatal(e)
	}
	add("u_mk_bbbbbbbbbbbb", 62002)
	if _, e = a.AttachAccountHome(ctx, 1, "mk_aaaaaaaaaaaa", nil); !errors.Is(e, ErrSharedWorkspaceRule) {
		t.Fatalf("an ended seat must not run the pass: %v", e)
	}
	r, e = a.AttachAccountHome(ctx, 2, "mk_bbbbbbbbbbbb", nil)
	if e != nil || !r.Carried || accounts["u_mk_bbbbbbbbbbbb"].home != dirA {
		t.Fatalf("handover: %+v %v", r, e)
	}
	info, e := os.Lstat(filepath.Join(dirA, "marker"))
	if e != nil || int(info.Sys().(*syscall.Stat_t).Uid) != 62002 {
		t.Fatalf("the environment did not follow the account: %v", e)
	}
	if h := accounts["u_mk_aaaaaaaaaaaa"].home; h == dirA || accthome.IsAccountHome(homes, h) {
		t.Fatalf("ended seat still points at the account home: %s", h)
	}
	// the other account's home is another directory, owned by its own seat, 0700
	oi, _ := os.Lstat(dirB)
	if oi.Mode().Perm() != 0700 || int(oi.Sys().(*syscall.Stat_t).Uid) != 62003 {
		t.Fatal("other account's home shape")
	}
	if _, e := os.Lstat(filepath.Join(dirB, "marker")); e == nil {
		t.Fatal("another account sees the marker")
	}
	// the ended seat is deleted after its retention: only its private home goes
	res, e := a.DeleteSeatAccount(ctx, 1, "mk_aaaaaaaaaaaa", func() time.Time { return now })
	if e != nil || !res.Complete {
		t.Fatalf("delete ended seat: %+v %v", res, e)
	}
	if _, e := os.Lstat(filepath.Join(dirA, "marker")); e != nil {
		t.Fatalf("deleting an ended seat removed the account home: %v", e)
	}
	// the holder itself ends and is deleted, the account's last seat: the home goes with it
	if _, e = db.Exec(`UPDATE users SET status='expired', expires_at=? WHERE id=2`, old); e != nil {
		t.Fatal(e)
	}
	res, e = a.DeleteSeatAccount(ctx, 2, "mk_bbbbbbbbbbbb", func() time.Time { return now })
	if e != nil || !res.Complete {
		t.Fatalf("delete holder: %+v %v", res, e)
	}
	if _, e := os.Lstat(dirA); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("account home left after the last seat")
	}
	if _, e := os.Lstat(dirB); e != nil {
		t.Fatal("another account's home was touched")
	}
	for _, c := range calls {
		if c == "/usr/sbin/userdel" {
			return
		}
	}
	t.Fatal("userdel never ran")
}
