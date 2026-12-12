//go:build linux

package ops

import (
	"context"
	"database/sql"
	"errors"
	_ "modernc.org/sqlite"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"testing"
)

type accountRunFunc func(context.Context, string, ...string) ([]byte, error)

func (f accountRunFunc) Run(c context.Context, p string, a ...string) ([]byte, error) {
	return f(c, p, a...)
}

type accountExit int

func (e accountExit) Error() string { return "synthetic fixed command exit" }
func (e accountExit) ExitCode() int { return int(e) }

type accountLockEnv struct {
	a         *AccountLocker
	db        *sql.DB
	home, key string
	v         lockAccount
	calls     []string
}

func accountLockFixture(t *testing.T) *accountLockEnv {
	t.Helper()
	db, e := sql.Open("sqlite", filepath.Join(t.TempDir(), "off-accounts.db"))
	if e != nil {
		t.Fatal(e)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { db.Close() })
	if _, e = db.Exec(`CREATE TABLE users(id INTEGER PRIMARY KEY,username TEXT,status TEXT,expires_at INTEGER);INSERT INTO users VALUES(1,'alice','expired',50);`); e != nil {
		t.Fatal(e)
	}
	home := filepath.Join(t.TempDir(), "home")
	if e = os.Mkdir(home, 0700); e != nil {
		t.Fatal(e)
	}
	uid, gid := os.Geteuid(), os.Getegid()
	if uid == 0 {
		uid, gid = 65533, 65533
	}
	if e = os.Chown(home, uid, gid); e != nil {
		t.Fatal(e)
	}
	ssh := filepath.Join(home, ".ssh")
	if e = os.Mkdir(ssh, 0700); e != nil {
		t.Fatal(e)
	}
	if e = os.Chown(ssh, uid, gid); e != nil {
		t.Fatal(e)
	}
	key := filepath.Join(ssh, "authorized_keys")
	if e = os.WriteFile(key, []byte("synthetic public-key fixture only"), 0600); e != nil {
		t.Fatal(e)
	}
	if e = os.Chown(key, uid, gid); e != nil {
		t.Fatal(e)
	}
	env := &accountLockEnv{db: db, home: home, key: key, v: lockAccount{"u_alice", home, uid, gid}}
	env.a = NewAccountLocker(db, accountRunFunc(func(_ context.Context, p string, args ...string) ([]byte, error) {
		line := p + " " + strings.Join(args, " ")
		if len(env.calls) == 0 && line != "/usr/bin/pkill -KILL -u u_alice" {
			t.Fatal("not fixed first cutoff command")
		}
		if len(env.calls) == 1 && line != "/usr/sbin/usermod --expiredate 1 u_alice" {
			t.Fatal("not fixed second expire command")
		}
		if _, e := os.Lstat(key); e != nil {
			t.Fatal("key removed before process/account cutoff")
		}
		env.calls = append(env.calls, line)
		return nil, nil
	}))
	env.a.lookup = func(name string) (lockAccount, error) {
		if name != "u_alice" {
			t.Fatal("wrong OS lookup")
		}
		return env.v, nil
	}
	//The deployment gate itself is tested below. This private record-only fixture
	//models an already-root service without executing any privileged command.
	env.a.effectiveUID = func() int { return 0 }
	return env
}
func accountLockExec(t *testing.T, db *sql.DB, q string) {
	t.Helper()
	if _, e := db.Exec(q); e != nil {
		t.Fatal(e)
	}
}
func TestAccountLockFixedOrderAndIdempotency(t *testing.T) {
	e := accountLockFixture(t)
	result, err := e.a.Lock(context.Background(), 1, "alice")
	if err != nil || !result.Complete || result.OutcomeUnknown || !result.KillAttempted || !result.KillCommandSucceeded || !result.ExpireAttempted || !result.ExpireCommandSucceeded || !result.KeyRemovalAttempted || !result.KeysAbsent || len(e.calls) != 2 {
		t.Fatal("incomplete cutoff metadata", err, result)
	}
	if _, err = os.Lstat(e.key); !os.IsNotExist(err) {
		t.Fatal("owned fixed authorized_keys not removed")
	}
	//A missing OS account is idempotent without attempting commands or home IO.
	e.a.lookup = func(string) (lockAccount, error) { return lockAccount{}, user.UnknownUserError("u_alice") }
	if err = e.a.LockUser(context.Background(), 1, "alice"); err != nil || len(e.calls) != 2 {
		t.Fatal("missing OS account not idempotent", err)
	}
	var name, status string
	var expiry int
	if err = e.db.QueryRow("SELECT username,status,expires_at FROM users").Scan(&name, &status, &expiry); err != nil || name != "alice" || status != "expired" || expiry != 50 {
		t.Fatal("adapter altered SQL account state")
	}
}
func TestAccountLockRefusalsAndContinuedCleanup(t *testing.T) {
	for _, kind := range []string{"active", "wrongName", "nonroot", "rootTarget", "publicHome", "homeLink", "sshLink", "keyLink", "killFailure", "killNoProcesses", "expireFailure", "bindingRestored"} {
		t.Run(kind, func(t *testing.T) {
			e := accountLockFixture(t)
			outside := filepath.Join(t.TempDir(), "outside")
			if err := os.WriteFile(outside, []byte("unrelated preserved"), 0600); err != nil {
				t.Fatal(err)
			}
			name := "alice"
			switch kind {
			case "active":
				accountLockExec(t, e.db, "UPDATE users SET status='active'")
			case "wrongName":
				name = "other"
			case "nonroot":
				e.a.effectiveUID = func() int { return 1000 }
			case "rootTarget":
				e.v.uid = 0
			case "publicHome":
				if err := os.Chmod(e.home, 0755); err != nil {
					t.Fatal(err)
				}
			case "homeLink":
				p := e.home + "-link"
				if err := os.Symlink(e.home, p); err != nil {
					t.Fatal(err)
				}
				e.v.home = p
			case "sshLink":
				if err := os.Remove(e.key); err != nil {
					t.Fatal(err)
				}
				if err := os.Remove(filepath.Dir(e.key)); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(filepath.Dir(outside), filepath.Dir(e.key)); err != nil {
					t.Fatal(err)
				}
			case "keyLink":
				if err := os.Remove(e.key); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(outside, e.key); err != nil {
					t.Fatal(err)
				}
			}
			base := e.a.runner
			e.a.runner = accountRunFunc(func(c context.Context, p string, args ...string) ([]byte, error) {
				if kind == "sshLink" {
					e.calls = append(e.calls, p+" "+strings.Join(args, " "))
					return nil, nil
				}
				out, err := base.Run(c, p, args...)
				if err != nil {
					return out, err
				}
				if p == "/usr/bin/pkill" {
					switch kind {
					case "killFailure":
						return nil, errors.New("sensitive raw runner failure must be hidden")
					case "killNoProcesses":
						return nil, accountExit(1)
					case "bindingRestored":
						accountLockExec(t, e.db, "UPDATE users SET status='active'")
					}
				}
				if p == "/usr/sbin/usermod" && kind == "expireFailure" {
					return nil, errors.New("private account command detail")
				}
				return out, nil
			})
			result, err := e.a.Lock(context.Background(), 1, name)
			switch kind {
			case "active", "wrongName", "nonroot", "rootTarget", "publicHome", "homeLink":
				if err == nil || len(e.calls) != 0 || result.KeyRemovalAttempted {
					t.Fatal("unsafe binding/permission executed effects", err, result)
				}
			case "sshLink":
				if err != ErrAccountLockPartial || len(e.calls) != 2 || result.KeysAbsent || !result.OutcomeUnknown {
					t.Fatal("directory symlink cleanup accepted", err, result)
				}
			case "keyLink", "killNoProcesses":
				if err != nil || !result.Complete || !result.KeysAbsent {
					t.Fatal("safe idempotent cutoff failed", err, result)
				}
			case "killFailure", "expireFailure":
				if err != ErrAccountLockPartial || len(e.calls) != 2 || !result.KeysAbsent || !result.OutcomeUnknown {
					t.Fatal("command failure skipped remaining cleanup", err, result)
				}
			case "bindingRestored":
				if err != ErrAccountLockBinding || len(e.calls) != 1 || result.ExpireAttempted || result.KeyRemovalAttempted {
					t.Fatal("restored binding received later effect", err, result)
				}
			}
			if err != nil && (strings.Contains(err.Error(), "sensitive raw") || strings.Contains(err.Error(), "private account")) {
				t.Fatal("raw command error leaked")
			}
			raw, readErr := os.ReadFile(outside)
			if readErr != nil || string(raw) != "unrelated preserved" {
				t.Fatal("outside key-link target changed")
			}
		})
	}
}
