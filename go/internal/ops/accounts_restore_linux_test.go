//go:build linux

package ops

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"database/sql"
	"errors"
	"os"
	"os/user"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	_ "modernc.org/sqlite"
)

type restoreEnv struct {
	r              *AccountRestorer
	a              *AccountLocker
	db             *sql.DB
	home, key, pub string
	v              lockAccount
	calls          [][]string
	at             int64
}

func restoreFixture(t *testing.T) *restoreEnv {
	t.Helper()
	db, e := sql.Open("sqlite", filepath.Join(t.TempDir(), "restore.db"))
	if e != nil {
		t.Fatal(e)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { db.Close() })
	_, e = db.Exec(`CREATE TABLE users(id INTEGER PRIMARY KEY,username TEXT,status TEXT,expires_at INTEGER,plan_id INTEGER,ssh_access INTEGER,ssh_pubkey TEXT NOT NULL);CREATE TABLE plans(id INTEGER PRIMARY KEY,ssh_access INTEGER);CREATE TABLE gateway_keys(user_id INTEGER PRIMARY KEY,key_id TEXT);INSERT INTO plans VALUES(1,1);INSERT INTO users VALUES(1,'alice','suspended',200,1,0,'');INSERT INTO gateway_keys VALUES(1,'synthetic-current-public-id');`)
	if e != nil {
		t.Fatal(e)
	}
	pub, e := ssh.NewPublicKey(ed25519.PublicKey(bytes.Repeat([]byte{7}, ed25519.PublicKeySize)))
	if e != nil {
		t.Fatal(e)
	}
	text := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))) + " synthetic-comment"
	if _, e = db.Exec("UPDATE users SET ssh_pubkey=?", text); e != nil {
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
	env := &restoreEnv{db: db, home: home, key: filepath.Join(home, ".ssh/authorized_keys"), pub: text, v: lockAccount{"u_alice", home, uid, gid}, at: 100}
	env.a = NewAccountLocker(db, accountRunFunc(func(_ context.Context, program string, args ...string) ([]byte, error) {
		if program != "/usr/sbin/usermod" {
			t.Fatal("unfixed executable")
		}
		expected := []string{"--expiredate", "", "u_alice"}
		if len(env.calls)%2 == 1 {
			expected = []string{"-p", "*", "u_alice"}
		}
		if !reflect.DeepEqual(args, expected) {
			t.Fatal("unfixed argument or lost empty expiredate")
		}
		env.calls = append(env.calls, append([]string{}, args...))
		return nil, nil
	}))
	env.a.lookup = func(name string) (lockAccount, error) {
		if name != "u_alice" {
			t.Fatal("wrong bound OS user")
		}
		return env.v, nil
	}
	env.a.effectiveUID = func() int { return 0 }
	env.r = NewAccountRestorer(env.a, func() time.Time { return time.Unix(env.at, 0) })
	return env
}
func restoreExec(t *testing.T, e *restoreEnv, q string, args ...any) {
	t.Helper()
	if _, err := e.db.Exec(q, args...); err != nil {
		t.Fatal(err)
	}
}
func restorePut(t *testing.T, e *restoreEnv, raw string) {
	t.Helper()
	d := filepath.Dir(e.key)
	if err := os.MkdirAll(d, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(d, e.v.uid, e.v.gid); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(e.key, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(e.key, e.v.uid, e.v.gid); err != nil {
		t.Fatal(err)
	}
}
func TestAccountRestoreRealKeyAndInstallOnly(t *testing.T) {
	e := restoreFixture(t)
	profile := filepath.Join(e.home, ".profile")
	if err := os.WriteFile(profile, []byte("unknown user profile unchanged\n"), 0600); err != nil {
		t.Fatal(err)
	}
	result, err := e.r.UnlockUser(context.Background(), 1, "alice")
	if err != nil || !result.Complete || !result.UnlockCommandSucceeded || !result.PasswordResetCommandSucceeded || !result.KeyInstalled || !result.KeyChanged || result.OutcomeUnknown || len(e.calls) != 2 {
		t.Fatal("not complete bounded OS restoration", err, result)
	}
	raw, err := os.ReadFile(e.key)
	if err != nil || string(raw) != e.pub+"\n" {
		t.Fatal("actual authoritative key not installed")
	}
	info, err := os.Stat(e.key)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("not private key file")
	}
	before := info
	again, err := e.r.UnlockUser(context.Background(), 1, "alice")
	after, statErr := os.Stat(e.key)
	if err != nil || statErr != nil || !again.KeyInstalled || again.KeyChanged || !os.SameFile(before, after) || len(e.calls) != 4 {
		t.Fatal("explicit source-idempotent replay rotated key", err)
	}
	restoreExec(t, e, "UPDATE users SET status='active'")
	e.calls = nil
	candidate := strings.Replace(e.pub, "synthetic-comment", "new-own-key-comment", 1)
	installed, err := e.r.InstallPubkey(context.Background(), 1, "alice", candidate)
	if err != nil || !installed.Complete || !installed.KeyInstalled || !installed.KeyChanged || installed.UnlockAttempted || installed.PasswordResetAttempted || len(e.calls) != 0 {
		t.Fatal("install-only touched OS lock/password", err, installed)
	}
	var stored, status string
	if err = e.db.QueryRow("SELECT ssh_pubkey,status FROM users WHERE id=1").Scan(&stored, &status); err != nil || stored != e.pub || status != "active" {
		t.Fatal("install-before-DB-save ordering not retained")
	}
	raw, err = os.ReadFile(e.key)
	if err != nil || string(raw) != candidate+"\n" {
		t.Fatal("new candidate not written")
	}
	raw, err = os.ReadFile(profile)
	if err != nil || string(raw) != "unknown user profile unchanged\n" {
		t.Fatal("non-managed profile changed")
	}
}
func TestAccountRestoreGatesAndPartial(t *testing.T) {
	for _, kind := range []string{"expiryNull", "expiryZero", "expiryNow", "invited", "noSSH", "userSSH", "noGateway", "wrongName", "missingOS", "nonroot", "badKey", "emptyKey", "unlockFailure", "passwordFailure", "rotatedDuringUnlock", "expiresDuringUnlock", "sshLink", "keyLink"} {
		t.Run(kind, func(t *testing.T) {
			e := restoreFixture(t)
			name := "alice"
			outside := filepath.Join(t.TempDir(), "outside")
			if err := os.WriteFile(outside, []byte("outside-public-data"), 0600); err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "expiryNull":
				restoreExec(t, e, "UPDATE users SET expires_at=NULL")
			case "expiryZero":
				restoreExec(t, e, "UPDATE users SET expires_at=0")
			case "expiryNow":
				restoreExec(t, e, "UPDATE users SET expires_at=100")
			case "invited":
				restoreExec(t, e, "UPDATE users SET status='invited'")
			case "noSSH":
				restoreExec(t, e, "UPDATE plans SET ssh_access=0")
			case "userSSH":
				restoreExec(t, e, "UPDATE plans SET ssh_access=0")
				restoreExec(t, e, "UPDATE users SET ssh_access=1")
			case "noGateway":
				restoreExec(t, e, "UPDATE gateway_keys SET key_id=NULL")
			case "wrongName":
				name = "other"
			case "missingOS":
				e.a.lookup = func(string) (lockAccount, error) { return lockAccount{}, user.UnknownUserError("u_alice") }
			case "nonroot":
				e.a.effectiveUID = func() int { return 1000 }
			case "badKey":
				restoreExec(t, e, "UPDATE users SET ssh_pubkey='BEGIN OPENSSH PRIVATE KEY'")
			case "emptyKey":
				restoreExec(t, e, "UPDATE users SET ssh_pubkey=''")
			case "sshLink":
				if err := os.Symlink(filepath.Dir(outside), filepath.Dir(e.key)); err != nil {
					t.Fatal(err)
				}
			case "keyLink":
				restorePut(t, e, "old synthetic key\n")
				if err := os.Remove(e.key); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(outside, e.key); err != nil {
					t.Fatal(err)
				}
			}
			base := e.a.runner
			e.a.runner = accountRunFunc(func(c context.Context, p string, args ...string) ([]byte, error) {
				out, err := base.Run(c, p, args...)
				if err != nil {
					return out, err
				}
				if len(e.calls) == 1 {
					switch kind {
					case "unlockFailure":
						return nil, errors.New("private stderr credential-like text must not leak")
					case "rotatedDuringUnlock":
						restoreExec(t, e, "UPDATE gateway_keys SET key_id='other-current-id'")
					case "expiresDuringUnlock":
						e.at = 201
					}
				}
				if len(e.calls) == 2 && kind == "passwordFailure" {
					return nil, errors.New("private password operation detail")
				}
				return out, nil
			})
			result, err := e.r.UnlockUser(context.Background(), 1, name)
			switch kind {
			case "userSSH":
				if err != nil || !result.Complete || !result.KeyInstalled {
					t.Fatal("effective SSH OR semantics lost", err, result)
				}
			case "emptyKey":
				if err != nil || !result.Complete || !result.KeySkipped || result.KeyWriteAttempted || len(e.calls) != 2 {
					t.Fatal("source empty-key behavior changed", err, result)
				}
			case "unlockFailure", "passwordFailure":
				if err != ErrAccountRestorePartial || !result.OutcomeUnknown || !result.KeyInstalled || len(e.calls) != 2 || result.Complete {
					t.Fatal("partial command failure prevented remaining source cleanup", err, result)
				}
			case "rotatedDuringUnlock", "expiresDuringUnlock":
				if err != ErrAccountRestoreBinding || len(e.calls) != 1 || result.PasswordResetAttempted || result.KeyWriteAttempted {
					t.Fatal("stale binding received later effect", err, result)
				}
			case "sshLink", "keyLink":
				if err != ErrAccountRestorePartial || len(e.calls) != 2 || result.KeyInstalled || !result.OutcomeUnknown {
					t.Fatal("symlink target accepted", err, result)
				}
			default:
				if err == nil || len(e.calls) != 0 || result.UnlockAttempted || result.KeyWriteAttempted {
					t.Fatal("bad dependency/qualification executed effects", err, result)
				}
			}
			if err != nil && (strings.Contains(err.Error(), "private stderr") || strings.Contains(err.Error(), "private password")) {
				t.Fatal("raw runner detail leaked")
			}
			raw, readErr := os.ReadFile(outside)
			if readErr != nil || string(raw) != "outside-public-data" {
				t.Fatal("outside link target changed")
			}
		})
	}
}
func TestAccountRestorePublicKeySourceBoundaries(t *testing.T) {
	e := restoreFixture(t)
	restoreExec(t, e, "UPDATE users SET status='active'")
	for _, bad := range []string{"", "-----BEGIN PRIVATE KEY-----", "ssh-ed25519 not-base64", "ssh-ed25519 " + strings.Repeat("A", 40), strings.Repeat("x", maxRestorePublicKey+1), "ssh-rsa " + strings.Repeat("A", maxRestorePublicKey-len("ssh-rsa "))} {
		result, err := e.r.InstallPubkey(context.Background(), 1, "alice", bad)
		if err != ErrAccountPublicKey || result.KeyWriteAttempted || len(e.calls) != 0 {
			t.Fatal("invalid new candidate accepted")
		}
	}
	raw := "\t" + e.pub + "\r\n"
	result, err := e.r.InstallPubkey(context.Background(), 1, "alice", raw)
	if err != nil || !result.KeyInstalled || len(e.calls) != 0 {
		t.Fatal("source whitespace normalization lost", err)
	}
	stored, err := os.ReadFile(e.key)
	if err != nil || string(stored) != e.pub+"\n" {
		t.Fatal("normalized installed bytes differ")
	}
}
