//go:build linux

package ide

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type resetJobEnv struct {
	f         *adminResetFixture
	path      string
	cfg       PasswordResetJobConfiguration
	deps      passwordResetJobDependencies
	authCalls int
}

func newResetJobEnv(t *testing.T) *resetJobEnv {
	t.Helper()
	f := newAdminResetFixture(t)
	bootstrapExec(t, f.e.db, `CREATE TABLE admins(id INTEGER PRIMARY KEY,username TEXT UNIQUE,status TEXT,must_change INTEGER);INSERT INTO admins VALUES(7,'admin','active',0);CREATE TABLE admin_recovery_accounts(admin_id INTEGER PRIMARY KEY,revision INTEGER);INSERT INTO admin_recovery_accounts VALUES(7,3)`)
	cfg := PasswordResetJobConfiguration{Protocol: PasswordResetJobProtocol, Enabled: true, ConfigDirectory: f.e.configDir, Bind: "127.0.0.1"}
	e := &resetJobEnv{f: f, cfg: cfg, deps: passwordResetJobDependencies{root: f.e.deps.root, euid: f.e.deps.euid, owner: f.e.deps.owner, now: f.e.deps.now, lookup: f.e.deps.lookup, runner: f.host}}
	e.manifest(t)
	return e
}
func (e *resetJobEnv) manifest(t *testing.T) {
	t.Helper()
	raw, err := resetJobConfigBytes(e.cfg)
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256(raw)
	e.path = filepath.Join(e.f.e.dir, passwordResetConfigPrefix+hex.EncodeToString(h[:])+".json")
	provisionJobTestWrite(t, e.path, raw, e.f.e.home.UID)
}

// This records the request-authority seam, but still executes real MAIN admin
// status/revision checks. It is NOT a substitute for command signed-session
// tests or actual HTTP authentication; no public approval boolean is returned.
func (e *resetJobEnv) authorize(c context.Context, a PasswordResetJobAuthContext, id int64, name, actor string) error {
	e.authCalls++
	if id != 1 || name != "alice" || actor != "admin" {
		return ErrAdminResetAuthorization
	}
	return a.RequireCurrentAdmin(c, 7, "admin", 3)
}
func TestPasswordResetJobActualPrivateWorkflow(t *testing.T) {
	e := newResetJobEnv(t)
	r, err := runPasswordResetJob(context.Background(), e.path, 1, "alice", "admin", e.authorize, e.deps)
	if err != nil || !r.Result().Stored() || !r.Result().Restarted() || r.Result().TemporaryPassword() == "" || e.authCalls != 1 || e.f.host.calls != 1 || r.CleanupPending() {
		t.Fatal("actual reset workflow", r, err)
	}
	hash, cipher, temp := adminResetStored(t, e.f)
	if hash == "original-hash" || len(cipher) == 0 || temp != 1 {
		t.Fatal("real durable reset missing")
	}
	if err = e.f.e.db.Ping(); err != nil {
		t.Fatal("job closed borrowed pool")
	}
}
func TestPasswordResetJobAuthorityBeforePrivateEffects(t *testing.T) {
	for _, kind := range []string{"nil", "disabled", "admin-disabled", "must-change", "revision-changed", "wrong-actor", "denied-request", "nil-privilege"} {
		t.Run(kind, func(t *testing.T) {
			e := newResetJobEnv(t)
			auth := PasswordResetJobAuthorizer(e.authorize)
			actor := "admin"
			switch kind {
			case "nil":
				auth = nil
			case "disabled":
				e.cfg.Enabled = false
				e.manifest(t)
			case "admin-disabled":
				bootstrapExec(t, e.f.e.db, `UPDATE main.admins SET status='disabled'`)
			case "must-change":
				bootstrapExec(t, e.f.e.db, `UPDATE main.admins SET must_change=1`)
			case "revision-changed":
				bootstrapExec(t, e.f.e.db, `UPDATE main.admin_recovery_accounts SET revision=4`)
			case "wrong-actor":
				actor = "other"
			case "denied-request":
				auth = func(context.Context, PasswordResetJobAuthContext, int64, string, string) error {
					return ErrAdminResetAuthorization
				}
			case "nil-privilege":
				e.deps.euid = nil
			}
			lookupCalls := 0
			e.deps.lookup = func(string) (ManagedHome, error) { lookupCalls++; return e.f.e.home, nil }
			r, err := runPasswordResetJob(context.Background(), e.path, 1, "alice", actor, auth, e.deps)
			if err == nil || r.Result().TemporaryPassword() != "" || r.Result().Attempted() || lookupCalls != 0 || e.f.host.calls != 0 {
				t.Fatal("unverified request reached key/home/reset", kind, r, err)
			}
			hash, _, _ := adminResetStored(t, e.f)
			if hash != "original-hash" {
				t.Fatal("denied reset saved hash")
			}
		})
	}
}
func TestPasswordResetJobPartialAndRestartPending(t *testing.T) {
	for _, kind := range []string{"audit-abort", "restart-failure"} {
		t.Run(kind, func(t *testing.T) {
			e := newResetJobEnv(t)
			if kind == "audit-abort" {
				bootstrapExec(t, e.f.e.db, `CREATE TRIGGER reset_abort BEFORE INSERT ON main.audit_log WHEN NEW.action='ide.password_reset' BEGIN SELECT RAISE(ABORT,'synthetic');END`)
			} else {
				e.f.host.fail = true
			}
			r, err := runPasswordResetJob(context.Background(), e.path, 1, "alice", "admin", e.authorize, e.deps)
			if err == nil || !r.Result().ConfigChanged() || r.Result().TemporaryPassword() != "" {
				t.Fatal("partial reset misreported", r, err)
			}
			hash, _, _ := adminResetStored(t, e.f)
			if kind == "audit-abort" {
				if !errors.Is(err, ErrAdminResetPartial) || r.Result().Stored() || hash != "original-hash" || e.f.host.calls != 0 {
					t.Fatal("SQL rollback/restart", r, err)
				}
			} else if !errors.Is(err, ErrAdminResetStartPending) || !r.Result().Stored() || r.Result().Restarted() || hash == "original-hash" {
				t.Fatal("saved restart failure", r, err)
			}
		})
	}
}
func TestPasswordResetJobManifestIsNotAuthorization(t *testing.T) {
	e := newResetJobEnv(t)
	raw, err := resetJobConfigBytes(e.cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range [][]byte{append(append([]byte{}, raw...), []byte(`{}`)...), bytes.Replace(raw, []byte(`"enabled":true`), []byte(`"enabled":true,"enabled":false`), 1), bytes.Replace(raw, []byte(`"enabled":true`), []byte(`"enabled":null`), 1), bytes.Replace(raw, []byte(`"bind"`), []byte(`"approved"`), 1)} {
		if _, err = decodePasswordResetJob(b); err == nil {
			t.Fatal("bad deployment DATA accepted")
		}
	}
	// Missing genuine authorizer refuses even if every path is nonexistent.
	r, err := RunPasswordResetJob(context.Background(), "/nonexistent", 1, "alice", "admin", nil)
	if !errors.Is(err, ErrAdminResetAuthorization) || r.Result().TemporaryPassword() != "" {
		t.Fatal("actor became auth")
	}
	// New worker only reads existing key/config. No per-target managed path is
	// touched by decode or an unsigned/denied operation.
	if !strings.HasPrefix(filepath.Base(e.path), passwordResetConfigPrefix) {
		t.Fatal("fixed manifest")
	}
	if _, err = os.Stat(e.path); err != nil {
		t.Fatal(err)
	}
}
