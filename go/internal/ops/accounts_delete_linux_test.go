//go:build linux

package ops

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"testing"
	"time"

	_ "modernc.org/sqlite"
)

// Seat expiry day 30: the root delete re-checks the rule from the DB and
// only ever touches an expired main-site seat user past its retention.
func TestSeatAccountDelete(t *testing.T) {
	db, e := sql.Open("sqlite", filepath.Join(t.TempDir(), "seat-delete.db"))
	if e != nil {
		t.Fatal(e)
	}
	db.SetMaxOpenConns(1)
	defer db.Close()
	now := time.Unix(1_800_000_000, 0)
	old := now.Unix() - SeatRetentionSeconds - 10
	if _, e = db.Exec(`CREATE TABLE users(id INTEGER PRIMARY KEY,username TEXT,status TEXT,expires_at INTEGER);
CREATE TABLE market_seats(seat_ref TEXT PRIMARY KEY,buyer_ref TEXT,user_id INTEGER,secret TEXT,created_at INTEGER);
INSERT INTO users VALUES(1,'alice','expired',?),(2,'mk_0123456789ab','expired',?),(3,'mk_aaaaaaaaaaaa','expired',?),(4,'mk_bbbbbbbbbbbb','active',?),(5,'mk_cccccccccccc','expired',?);
INSERT INTO market_seats VALUES('s2','cb',2,'x',0),('s3','cb',3,'x',0),('s4','cb',4,'x',0),('s1','cb',1,'x',0);`, old, old, now.Unix()-86400, old, old); e != nil {
		t.Fatal(e)
	}
	ctx := context.Background()
	for _, c := range []struct {
		id   int64
		name string
		ok   bool
	}{
		{1, "alice", false},           // not a seat user name
		{2, "mk_0123456789ab", true},  // qualifies
		{3, "mk_aaaaaaaaaaaa", false}, // retention not over
		{4, "mk_bbbbbbbbbbbb", false}, // active
		{5, "mk_cccccccccccc", false}, // no market seat
		{2, "mk_ffffffffffff", false}, // name does not match the id
	} {
		if err := SeatDeleteAllowed(ctx, db, c.id, c.name, now.Unix()); (err == nil) != c.ok {
			t.Errorf("%d %s: %v", c.id, c.name, err)
		}
	}
	home := filepath.Join(t.TempDir(), "u_mk_0123456789ab")
	if e = os.Mkdir(home, 0o700); e != nil {
		t.Fatal(e)
	}
	exists := true
	var calls []string
	a := &AccountLocker{db: db, effectiveUID: func() int { return 0 },
		runner: accountRunFunc(func(_ context.Context, p string, args ...string) ([]byte, error) {
			calls = append(calls, p)
			if p == "/usr/sbin/userdel" {
				exists = false
				_ = os.RemoveAll(home)
			}
			return nil, nil
		}),
		lookup: func(name string) (lockAccount, error) {
			if !exists || name != "u_mk_0123456789ab" {
				return lockAccount{}, user.UnknownUserError(name)
			}
			return lockAccount{name, home, 60001, 60001}, nil
		}}
	if _, err := a.DeleteSeatAccount(ctx, 1, "alice", func() time.Time { return now }); !errors.Is(err, ErrAccountDeleteRule) || len(calls) != 0 {
		t.Fatalf("alice: %v %v", err, calls)
	}
	r, err := a.DeleteSeatAccount(ctx, 2, "mk_0123456789ab", func() time.Time { return now })
	if err != nil || !r.Complete || !r.IDEStopped || len(calls) != 3 || calls[0] != "/usr/bin/systemctl" || calls[2] != "/usr/sbin/userdel" {
		t.Fatalf("delete: %+v %v %v", r, err, calls)
	}
	// Idempotent: already gone (the unit is disabled again, a no-op).
	if r, err := a.DeleteSeatAccount(ctx, 2, "mk_0123456789ab", func() time.Time { return now }); err != nil || !r.Absent || len(calls) != 4 {
		t.Fatalf("again: %+v %v", r, err)
	}
	calls = nil
	// Not root: refused before any command.
	exists = true
	_ = os.Mkdir(home, 0o700)
	a.effectiveUID = func() int { return 1000 }
	if _, err := a.DeleteSeatAccount(ctx, 2, "mk_0123456789ab", func() time.Time { return now }); !errors.Is(err, ErrAccountLockPermission) || len(calls) != 0 {
		t.Fatalf("non-root: %v %v", err, calls)
	}
}

// Admin delete: the web marks the row 'deleting'; the worker accepts that
// exact row (any platform username) and nothing else.
func TestAdminAccountDelete(t *testing.T) {
	db, e := sql.Open("sqlite", filepath.Join(t.TempDir(), "admin-delete.db"))
	if e != nil {
		t.Fatal(e)
	}
	db.SetMaxOpenConns(1)
	defer db.Close()
	if _, e = db.Exec(`CREATE TABLE users(id INTEGER PRIMARY KEY,username TEXT,status TEXT,expires_at INTEGER);
CREATE TABLE market_seats(seat_ref TEXT PRIMARY KEY,buyer_ref TEXT,user_id INTEGER,secret TEXT,created_at INTEGER);
INSERT INTO users VALUES(1,'alice','active',NULL),(2,'probe1','deleting',NULL),(3,'probe2','deleted',NULL),(4,'Bad Name','deleting',NULL);`); e != nil {
		t.Fatal(e)
	}
	ctx := context.Background()
	now := time.Unix(1_800_000_000, 0)
	for _, c := range []struct {
		id   int64
		name string
		ok   bool
	}{
		{1, "alice", false},    // active: never
		{2, "probe1", true},    // marked by the admin delete
		{2, "alice", false},    // name does not match the id
		{3, "probe2", false},   // already tombstoned
		{4, "Bad Name", false}, // not a platform username
		{9, "ghost", false},    // no row
	} {
		if err := DeleteAllowed(ctx, db, c.id, c.name, now.Unix()); (err == nil) != c.ok {
			t.Errorf("%d %s: %v", c.id, c.name, err)
		}
	}
	home := filepath.Join(t.TempDir(), "u_probe1")
	if e = os.Mkdir(home, 0o700); e != nil {
		t.Fatal(e)
	}
	exists := true
	var calls [][]string
	a := &AccountLocker{db: db, effectiveUID: func() int { return 0 },
		runner: accountRunFunc(func(_ context.Context, p string, args ...string) ([]byte, error) {
			calls = append(calls, append([]string{p}, args...))
			if p == "/usr/sbin/userdel" {
				exists = false
				_ = os.RemoveAll(home)
			}
			return nil, nil
		}),
		lookup: func(name string) (lockAccount, error) {
			if !exists || name != "u_probe1" {
				return lockAccount{}, user.UnknownUserError(name)
			}
			return lockAccount{name, home, 60002, 60002}, nil
		}}
	if _, err := a.DeleteSeatAccount(ctx, 1, "alice", func() time.Time { return now }); !errors.Is(err, ErrAccountDeleteRule) || len(calls) != 0 {
		t.Fatalf("alice: %v %v", err, calls)
	}
	r, err := a.DeleteSeatAccount(ctx, 2, "probe1", func() time.Time { return now })
	if err != nil || !r.Complete || !r.IDEStopped || len(calls) != 3 {
		t.Fatalf("delete: %+v %v %v", r, err, calls)
	}
	want := []string{"/usr/bin/systemctl", "disable", "--now", "code-server@u_probe1.service"}
	if strings.Join(calls[0], " ") != strings.Join(want, " ") || calls[2][0] != "/usr/sbin/userdel" || calls[2][2] != "u_probe1" {
		t.Fatalf("commands %v", calls)
	}
	if _, e := os.Stat(home); !os.IsNotExist(e) {
		t.Fatal("home left behind")
	}
	if r, err := a.DeleteSeatAccount(ctx, 2, "probe1", func() time.Time { return now }); err != nil || !r.Absent {
		t.Fatalf("again: %+v %v", r, err)
	}
}
