//go:build linux

package ops

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	_ "modernc.org/sqlite"
	"os"
	"os/user"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

type accountCreateEnv struct {
	c                    *AccountCreator
	a                    *AccountLocker
	db                   *sql.DB
	v                    lockAccount
	home, profile, other string
	present              bool
	calls                int
	at                   int64
	create               func() error
}

func accountCreateFixture(t *testing.T) *accountCreateEnv {
	t.Helper()
	db, e := sql.Open("sqlite", filepath.Join(t.TempDir(), "account-create.db"))
	if e != nil {
		t.Fatal(e)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { db.Close() })
	_, e = db.Exec(`CREATE TABLE users(id INTEGER PRIMARY KEY,username TEXT,status TEXT,expires_at INTEGER,plan_id INTEGER,ssh_access INTEGER,ssh_pubkey TEXT NOT NULL);CREATE TABLE plans(id INTEGER PRIMARY KEY,ssh_access INTEGER);CREATE TABLE gateway_keys(user_id INTEGER PRIMARY KEY,key_id TEXT);INSERT INTO plans VALUES(1,1);INSERT INTO users VALUES(1,'alice','active',200,1,0,'');INSERT INTO gateway_keys VALUES(1,'synthetic-live-public-id');`)
	if e != nil {
		t.Fatal(e)
	}
	home := filepath.Join(t.TempDir(), "u_alice")
	uid, gid := os.Geteuid(), os.Getegid()
	if uid == 0 {
		uid, gid = 65533, 65533
	}
	env := &accountCreateEnv{db: db, v: lockAccount{"u_alice", home, uid, gid}, home: home, profile: filepath.Join(home, ".profile"), other: filepath.Join(home, ".bashrc"), at: 100}
	env.create = func() error {
		if e := os.Mkdir(home, 0755); e != nil {
			return e
		}
		if e := os.Chown(home, uid, gid); e != nil {
			return e
		}
		for _, p := range []string{env.profile, env.other} {
			if e := os.WriteFile(p, []byte("# unknown skeleton bytes\nexport KEEP=1.00\n"), 0644); e != nil {
				return e
			}
			if e := os.Chown(p, uid, gid); e != nil {
				return e
			}
		}
		env.present = true
		return nil
	}
	env.a = NewAccountLocker(db, accountRunFunc(func(_ context.Context, p string, args ...string) ([]byte, error) {
		if p != "/usr/sbin/useradd" || !reflect.DeepEqual(args, []string{"-m", "-s", "/bin/bash", "u_alice"}) {
			t.Fatal("nonfixed executable/argv")
		}
		env.calls++
		if e := env.create(); e != nil {
			t.Fatal(e)
		}
		return nil, nil
	}))
	env.a.lookup = func(name string) (lockAccount, error) {
		if name != "u_alice" {
			t.Fatal("wrong actual OS lookup")
		}
		if !env.present {
			return lockAccount{}, user.UnknownUserError(name)
		}
		return env.v, nil
	}
	env.a.effectiveUID = func() int { return 0 }
	env.c = NewAccountCreator(env.a, func() time.Time { return time.Unix(env.at, 0) })
	env.c.expectedHome = func(sys string) string {
		if sys != "u_alice" {
			t.Fatal("wrong expected home identity")
		}
		return home
	}
	return env
}
func createExec(t *testing.T, e *accountCreateEnv, q string) {
	t.Helper()
	if _, err := e.db.Exec(q); err != nil {
		t.Fatal(err)
	}
}
func createMode(t *testing.T, path string) os.FileMode {
	t.Helper()
	s, e := os.Stat(path)
	if e != nil {
		t.Fatal(e)
	}
	return s.Mode().Perm()
}
func TestAccountCreatePrivateSourceBridge(t *testing.T) {
	e := accountCreateFixture(t)
	result, err := e.c.EnsurePrivateAccount(context.Background(), 1, "alice")
	if err != nil || !result.Complete || !result.CreateAttempted || !result.CreateCommandSucceeded || !result.AccountObserved || !result.HomePrepared || !result.ProfilePrepared || !result.HomeChanged || !result.ProfileChanged || result.Partial || result.OutcomeUnknown || e.calls != 1 {
		t.Fatal("actual creation path not complete", err, result)
	}
	if createMode(t, e.home) != 0700 || createMode(t, e.profile) != 0600 || createMode(t, e.other) != 0644 {
		t.Fatal("fixed hardening changed wrong file or mode")
	}
	for _, p := range []string{e.profile, e.other} {
		raw, err := os.ReadFile(p)
		if err != nil || string(raw) != "# unknown skeleton bytes\nexport KEEP=1.00\n" {
			t.Fatal("skeleton bytes not preserved")
		}
	}
	before, err := os.Stat(e.profile)
	if err != nil {
		t.Fatal(err)
	}
	again, err := e.c.EnsurePrivateAccount(context.Background(), 1, "alice")
	after, statErr := os.Stat(e.profile)
	if err != nil || statErr != nil || !again.Existing || again.CreateAttempted || again.HomeChanged || again.ProfileChanged || e.calls != 1 || !os.SameFile(before, after) {
		t.Fatal("existing private account was recreated/repaired/unlocked", err, again)
	}
	var status, key string
	if err = e.db.QueryRow("SELECT status,key_id FROM users JOIN gateway_keys ON gateway_keys.user_id=users.id WHERE users.id=1").Scan(&status, &key); err != nil || status != "active" || key != "synthetic-live-public-id" {
		t.Fatal("creator changed SQL authority")
	}
}
func TestAccountCreateRefusalsAndUnknown(t *testing.T) {
	for _, kind := range []string{"invited", "expired", "noSSH", "noKey", "nonroot", "lookupFailure", "preexistingHome", "commandFailedMissing", "commandFailedPresent", "postLookupFailure", "rootUID", "wrongHome", "revokedDuringCreate", "profileLink", "profileHardlink", "noProfile"} {
		t.Run(kind, func(t *testing.T) {
			e := accountCreateFixture(t)
			outside := filepath.Join(t.TempDir(), "outside")
			if err := os.WriteFile(outside, []byte("outside unchanged"), 0644); err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "invited":
				createExec(t, e, "UPDATE users SET status='invited'")
			case "expired":
				createExec(t, e, "UPDATE users SET expires_at=100")
			case "noSSH":
				createExec(t, e, "UPDATE plans SET ssh_access=0")
			case "noKey":
				createExec(t, e, "UPDATE gateway_keys SET key_id=NULL")
			case "nonroot":
				e.a.effectiveUID = func() int { return 1000 }
			case "lookupFailure":
				e.a.lookup = func(string) (lockAccount, error) {
					return lockAccount{}, errors.New("unknown user text is not typed absence")
				}
			case "preexistingHome":
				if err := e.create(); err != nil {
					t.Fatal(err)
				}
				e.present = false
			}
			base := e.create
			e.create = func() error {
				if kind == "commandFailedMissing" {
					return nil
				}
				if err := base(); err != nil {
					return err
				}
				switch kind {
				case "rootUID":
					e.v.uid = 0
				case "wrongHome":
					e.v.home = filepath.Dir(e.home)
				case "revokedDuringCreate":
					createExec(t, e, "UPDATE users SET status='suspended'")
				case "profileLink":
					if err := os.Remove(e.profile); err != nil {
						return err
					}
					return os.Symlink(outside, e.profile)
				case "profileHardlink":
					return os.Link(e.profile, filepath.Join(e.home, "linked-profile"))
				case "noProfile":
					return os.Remove(e.profile)
				}
				return nil
			}
			runner := e.a.runner
			e.a.runner = accountRunFunc(func(c context.Context, p string, args ...string) ([]byte, error) {
				raw, err := runner.Run(c, p, args...)
				if err != nil {
					return raw, err
				}
				if kind == "commandFailedMissing" || kind == "commandFailedPresent" {
					return nil, errors.New("raw private OS failure must not escape")
				}
				if kind == "postLookupFailure" {
					e.a.lookup = func(string) (lockAccount, error) { return lockAccount{}, errors.New("temporary resolver failure") }
				}
				return raw, nil
			})
			result, err := e.c.EnsurePrivateAccount(context.Background(), 1, "alice")
			switch kind {
			case "invited", "expired", "noSSH", "noKey", "nonroot", "lookupFailure", "preexistingHome":
				if err == nil || e.calls != 0 || result.CreateAttempted || result.HomeChanged || result.ProfileChanged {
					t.Fatal("refused source executed effects", err, result)
				}
				if kind == "preexistingHome" && (createMode(t, e.home) != 0755 || createMode(t, e.profile) != 0644) {
					t.Fatal("orphan/preexisting home was adopted")
				}
			case "commandFailedMissing", "commandFailedPresent", "postLookupFailure":
				if err != ErrAccountCreateUnknown || !result.CreateAttempted || !result.Partial || !result.OutcomeUnknown || result.HomeChanged || result.ProfileChanged || result.Complete || e.calls != 1 {
					t.Fatal("unknown command result became private/ready", err, result)
				}
				if kind == "commandFailedPresent" && (!result.AccountObserved || createMode(t, e.home) != 0755) {
					t.Fatal("observed partial account was altered or hidden")
				}
			case "rootUID", "wrongHome", "revokedDuringCreate":
				if err == nil || !result.AccountObserved || !result.Partial || result.HomeChanged || result.ProfileChanged || result.Complete {
					t.Fatal("unqualified post-command identity was hardened", err, result)
				}
				if createMode(t, e.home) != 0755 {
					t.Fatal("partial account permissions changed after binding failure")
				}
			case "profileLink", "profileHardlink":
				if err == nil || !result.Partial || !result.HomeChanged || result.ProfileChanged || result.Complete {
					t.Fatal("unsafe skeleton profile accepted", err, result)
				}
				if kind == "profileHardlink" && createMode(t, e.profile) != 0644 {
					t.Fatal("hardlinked profile chmod escaped")
				}
			case "noProfile":
				if err != nil || !result.Complete || !result.ProfilePrepared || result.ProfileChanged || !result.HomeChanged {
					t.Fatal("absent profile should remain absent and usable", err, result)
				}
				if _, statErr := os.Lstat(e.profile); !os.IsNotExist(statErr) {
					t.Fatal("creator invented profile content")
				}
			}
			if err != nil && strings.Contains(err.Error(), "raw private OS") {
				t.Fatal("OS error leaked")
			}
			raw, readErr := os.ReadFile(outside)
			if readErr != nil || string(raw) != "outside unchanged" {
				t.Fatal("outside target changed")
			}
		})
	}
}
func TestAccountCreateExistingPrivateOnly(t *testing.T) {
	for _, kind := range []string{"private", "publicHome", "publicProfile"} {
		t.Run(kind, func(t *testing.T) {
			e := accountCreateFixture(t)
			if err := e.create(); err != nil {
				t.Fatal(err)
			}
			if kind != "publicHome" {
				if err := os.Chmod(e.home, 0700); err != nil {
					t.Fatal(err)
				}
			}
			if kind != "publicProfile" {
				if err := os.Chmod(e.profile, 0600); err != nil {
					t.Fatal(err)
				}
			}
			before := createMode(t, e.home)
			profile := createMode(t, e.profile)
			result, err := e.c.EnsurePrivateAccount(context.Background(), 1, "alice")
			if kind == "private" {
				if err != nil || !result.Complete || !result.Existing {
					t.Fatal("private existing account rejected", err, result)
				}
			} else if err != ErrAccountCreatePrivate || result.Complete {
				t.Fatal("existing nonprivate account silently adopted", err, result)
			}
			if e.calls != 0 || result.HomeChanged || result.ProfileChanged || createMode(t, e.home) != before || createMode(t, e.profile) != profile {
				t.Fatal("existing account was repaired/unlocked")
			}
			if strings.Contains(fmt.Sprintf("%v %#v", result, result), e.home) {
				t.Fatal("result exposed home")
			}
		})
	}
}
