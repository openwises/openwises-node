//go:build linux

package ide

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
	_ "modernc.org/sqlite"
	"openwises/platform/internal/runtimes"
)

func ownPasswordFixture(t *testing.T) (*OwnPasswordSetter, *sql.DB, string, *int, *int) {
	t.Helper()
	db, e := sql.Open("sqlite", ":memory:")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { db.Close() })
	db.SetMaxOpenConns(1)
	_, e = db.Exec(`CREATE TABLE users(id INTEGER PRIMARY KEY,username TEXT,status TEXT,expires_at INTEGER,ssh_access INTEGER,plan_id INTEGER);CREATE TABLE plans(id INTEGER PRIMARY KEY,ssh_access INTEGER);CREATE TABLE gateway_keys(user_id INTEGER,key_id TEXT);CREATE TABLE ide_access(user_id INTEGER PRIMARY KEY,port INTEGER,pw_hash TEXT,secret_enc TEXT,temp INTEGER,updated_at INTEGER);CREATE TABLE audit_log(id INTEGER PRIMARY KEY,actor TEXT NOT NULL,action TEXT NOT NULL,target TEXT NOT NULL,detail TEXT NOT NULL,created_at INTEGER NOT NULL);INSERT INTO users VALUES(1,'alice','active',200,1,NULL);INSERT INTO gateway_keys VALUES(1,'synthetic-public-id');INSERT INTO ide_access VALUES(1,19001,'old-fixture-hash','old-synthetic-ciphertext',1,50);`)
	if e != nil {
		t.Fatal(e)
	}
	root := t.TempDir()
	if e = os.Chmod(root, 0700); e != nil {
		t.Fatal(e)
	}
	auth, restarts := new(int), new(int)
	s := &OwnPasswordSetter{Service: &Service{Repo: SQLRepository{DB: db}, Enabled: true, Now: func() time.Time { return time.Unix(100, 0) }}, DB: db, Bind: "127.0.0.1", Home: func(name string) (ManagedHome, error) {
		if name != "u_alice" {
			t.Fatal("wrong account")
		}
		return ManagedHome{root, os.Geteuid(), os.Getegid()}, nil
	}, Authorize: func(_ context.Context, id int64, name string) error {
		if id != 1 || name != "alice" {
			t.Fatal("wrong reauthentication identity")
		}
		*auth++
		return nil
	}, Restart: func(_ context.Context, name string) error {
		if name != "u_alice" {
			t.Fatal("wrong service")
		}
		*restarts++
		return nil
	}}
	return s, db, root, auth, restarts
}
func ownPasswordExec(t *testing.T, db *sql.DB, query string, args ...any) {
	t.Helper()
	if _, e := db.Exec(query, args...); e != nil {
		t.Fatal(e)
	}
}
func ownPasswordRow(t *testing.T, db *sql.DB) (string, sql.NullString, int, int64) {
	t.Helper()
	var hash string
	var secret sql.NullString
	var temp int
	var updated int64
	if e := db.QueryRow(`SELECT pw_hash,secret_enc,temp,updated_at FROM ide_access WHERE user_id=1`).Scan(&hash, &secret, &temp, &updated); e != nil {
		t.Fatal(e)
	}
	return hash, secret, temp, updated
}
func TestOwnPasswordSuccessfulExplicitWorkflow(t *testing.T) {
	s, db, root, auth, restarts := ownPasswordFixture(t)
	password := "汉字密码测试甲8" //8 Unicode codepoints, synthetic only.
	other := filepath.Join(root, "unrelated-user-file")
	if e := os.WriteFile(other, []byte("preserve"), 0600); e != nil {
		t.Fatal(e)
	}
	s.Restart = func(_ context.Context, name string) error {
		if name != "u_alice" {
			t.Fatal("wrong service")
		}
		*restarts++
		hash, secret, temp, updated := ownPasswordRow(t, db)
		if bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) != nil || secret.Valid || temp != 0 || updated != 100 {
			t.Fatal("restart preceded durable password save")
		}
		return nil
	}
	if e := s.SetOwnPassword(context.Background(), 1, password); e != nil {
		t.Fatal(e)
	}
	hash, _, _, _ := ownPasswordRow(t, db)
	cost, e := bcrypt.Cost([]byte(hash))
	if e != nil || cost != 12 || *auth != 1 || *restarts != 1 {
		t.Fatal("wrong cost or explicit call count")
	}
	b, e := os.ReadFile(filepath.Join(root, runtimes.CodeServerConfigPath))
	if e != nil || strings.Contains(string(b), password) || !strings.Contains(string(b), "\nauth: none\n") {
		t.Fatal("managed config missing (auth: none, no password)")
	}
	info, e := os.Stat(filepath.Join(root, runtimes.CodeServerConfigPath))
	if e != nil || info.Mode().Perm() != 0600 {
		t.Fatal("nonprivate config")
	}
	b, e = os.ReadFile(other)
	if e != nil || string(b) != "preserve" {
		t.Fatal("unrelated user file changed")
	}
	var actor, action, target, detail string
	var at int64
	if e = db.QueryRow(`SELECT actor,action,target,detail,created_at FROM audit_log`).Scan(&actor, &action, &target, &detail, &at); e != nil || actor != "user:1" || action != "ide.password_self_set" || target != "alice" || detail != "Portal account reauthenticated" || at != 100 {
		t.Fatal("wrong audit")
	}
}
func TestOwnPasswordRejectionBeforeWrites(t *testing.T) {
	for _, name := range []string{"reauth", "noAuthorize", "noRestart", "noHome", "disabled", "expired", "suspended", "SSH", "key", "IDE", "identity", "binding", "link", "shortUnicode", "composition", "bytes", "control", "invalidUTF8", "SQLPool"} {
		t.Run(name, func(t *testing.T) {
			s, db, root, _, restarts := ownPasswordFixture(t)
			password := "synthetic-Password7"
			id := int64(1)
			switch name {
			case "reauth":
				s.Authorize = func(context.Context, int64, string) error { return errors.New("private reauthentication failure") }
			case "noAuthorize":
				s.Authorize = nil
			case "noRestart":
				s.Restart = nil
			case "noHome":
				s.Home = nil
			case "disabled":
				s.Service.Enabled = false
			case "expired":
				ownPasswordExec(t, db, `UPDATE users SET expires_at=100`)
			case "suspended":
				ownPasswordExec(t, db, `UPDATE users SET status='suspended'`)
			case "SSH":
				ownPasswordExec(t, db, `UPDATE users SET ssh_access=0`)
			case "key":
				ownPasswordExec(t, db, `UPDATE gateway_keys SET key_id=' '`)
			case "IDE":
				ownPasswordExec(t, db, `UPDATE ide_access SET port=0`)
			case "identity":
				id = 2
			case "binding":
				s.Authorize = func(context.Context, int64, string) error {
					ownPasswordExec(t, db, `UPDATE users SET status='suspended'`)
					return nil
				}
			case "link":
				if e := os.Symlink(t.TempDir(), filepath.Join(root, ".config")); e != nil {
					t.Fatal(e)
				}
			case "shortUnicode":
				password = "汉字密码甲乙7"
			case "composition":
				password = "abcdefgh"
			case "bytes":
				password = strings.Repeat("a", 72) + "7"
			case "control":
				password = "abcdefg7\x7f"
			case "invalidUTF8":
				password = "abcdefg7" + string([]byte{255})
			case "SQLPool":
				other, e := sql.Open("sqlite", ":memory:")
				if e != nil {
					t.Fatal(e)
				}
				defer other.Close()
				s.DB = other
			}
			e := s.SetOwnPassword(context.Background(), id, password)
			if e == nil {
				t.Fatal("invalid request accepted")
			}
			if strings.Contains(e.Error(), password) {
				t.Fatal("error echoed password")
			}
			hash, _, temp, updated := ownPasswordRow(t, db)
			if hash != "old-fixture-hash" || temp != 1 || updated != 50 || *restarts != 0 {
				t.Fatal("rejection changed password state or restarted")
			}
			if _, e = os.Lstat(filepath.Join(root, runtimes.CodeServerConfigPath)); !errors.Is(e, os.ErrNotExist) {
				t.Fatal("rejection created config")
			}
		})
	}
	//Source str.isdigit includes superscript digits, but not fractions.
	if e := validateOwnPassword("abcdefg²"); e != nil {
		t.Fatal("Python digit compatibility")
	}
	if e := validateOwnPassword("abcdefg½"); !errors.Is(e, ErrPasswordComposition) {
		t.Fatal("fraction treated as digit")
	}
}
func TestOwnPasswordFailureStagesRemainExplicit(t *testing.T) {
	t.Run("savedRestartPending", func(t *testing.T) {
		s, db, _, _, restarts := ownPasswordFixture(t)
		password := "synthetic-Password7"
		s.Restart = func(context.Context, string) error { *restarts++; return errors.New("private runner output") }
		if e := s.SetOwnPassword(context.Background(), 1, password); !errors.Is(e, ErrPasswordRestartPending) {
			t.Fatal("wrong saved/restart outcome")
		}
		hash, secret, temp, _ := ownPasswordRow(t, db)
		if bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) != nil || secret.Valid || temp != 0 || *restarts != 1 {
			t.Fatal("saved password lost or restart retried")
		}
		var n int
		if e := db.QueryRow(`SELECT count(*) FROM audit_log WHERE action='ide.password_restart_failed'`).Scan(&n); e != nil || n != 1 {
			t.Fatal("missing restart diagnostic")
		}
	})
	t.Run("auditAbortAfterFile", func(t *testing.T) {
		s, db, root, _, restarts := ownPasswordFixture(t)
		ownPasswordExec(t, db, `CREATE TRIGGER reject_self_audit BEFORE INSERT ON audit_log BEGIN SELECT RAISE(ABORT,'synthetic audit fault'); END;`)
		if e := s.SetOwnPassword(context.Background(), 1, "synthetic-Password7"); !errors.Is(e, ErrPasswordPersistence) {
			t.Fatal("file/database partial state not reported")
		}
		hash, secret, temp, updated := ownPasswordRow(t, db)
		if hash != "old-fixture-hash" || !secret.Valid || temp != 1 || updated != 50 || *restarts != 0 {
			t.Fatal("audit failure committed password or restarted")
		}
		if _, e := os.Stat(filepath.Join(root, runtimes.CodeServerConfigPath)); e != nil {
			t.Fatal("file side effect not actually reached")
		}
	})
}
