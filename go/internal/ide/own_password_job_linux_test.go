//go:build linux

package ide

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

type ownJobEnv struct {
	f                        *adminResetFixture
	cfg                      OwnPasswordJobConfiguration
	path                     string
	deps                     passwordResetJobDependencies
	portalPassword, revision string
	authCalls                int
}

func newOwnJobEnv(t *testing.T) *ownJobEnv {
	t.Helper()
	f := newAdminResetFixture(t)
	portal := "CurrentPortalFixture23"
	hash, e := bcrypt.GenerateFromPassword([]byte(portal), bcrypt.MinCost)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = f.e.db.Exec(`ALTER TABLE main.users ADD COLUMN password_hash TEXT;UPDATE main.users SET password_hash=?;UPDATE main.ide_access SET secret_enc=x'010203',temp=1`, string(hash)); e != nil {
		t.Fatal(e)
	}
	out := &ownJobEnv{f: f, cfg: OwnPasswordJobConfiguration{Protocol: OwnPasswordJobProtocol, Enabled: true, ConfigDirectory: f.e.configDir, Bind: "127.0.0.1"}, deps: passwordResetJobDependencies{root: f.e.deps.root, euid: f.e.deps.euid, owner: f.e.deps.owner, now: f.e.deps.now, lookup: f.e.deps.lookup, runner: f.host}, portalPassword: portal, revision: ownPasswordRevision(string(hash))}
	out.manifest(t)
	return out
}
func (e *ownJobEnv) manifest(t *testing.T) {
	t.Helper()
	raw, err := ownJobConfigBytes(e.cfg)
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256(raw)
	e.path = filepath.Join(e.f.e.dir, ownPasswordConfigPrefix+hex.EncodeToString(h[:])+".json")
	provisionJobTestWrite(t, e.path, raw, e.f.e.home.UID)
}

// Recorded request transport, real current MAIN bcrypt/password revision check.
// Signed-session/CSRF verification is exercised separately by the new command.
func (e *ownJobEnv) authorize(c context.Context, a OwnPasswordJobAuthContext, id int64, name string) error {
	e.authCalls++
	return a.RequireCurrentUser(c, id, name, e.revision, e.portalPassword)
}
func TestOwnPasswordJobRealStoreAndQuotedUnicodeYAML(t *testing.T) {
	e := newOwnJobEnv(t)
	if err := os.Remove(filepath.Join(e.f.e.configDir, "master.key")); err != nil {
		t.Fatal(err)
	}
	password := "汉字密码8\\\"Quoted"
	r, err := runOwnPasswordJob(context.Background(), e.path, 1, "alice", password, e.authorize, e.deps)
	if err != nil || !r.Stored() || !r.Restarted() || r.OutcomeUnknown() || r.FailureCode() != "" || e.f.host.calls != 1 {
		t.Fatal("actual private self-password save", r, err)
	}
	var hash, kind string
	var temp int
	if err = e.f.e.db.QueryRow(`SELECT pw_hash,typeof(secret_enc),temp FROM main.ide_access WHERE user_id=1`).Scan(&hash, &kind, &temp); err != nil || temp != 0 || kind != "null" || bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) != nil {
		t.Fatal("wrong temp/cipher/newhash", err)
	}
	if !ownPasswordYAMLMatches(e.f.e.home, e.cfg.Bind, 19001, password) {
		t.Fatal("quoted/Unicode chosen password changed")
	}
	var actor, action string
	if err = e.f.e.db.QueryRow(`SELECT actor,action FROM main.audit_log WHERE action='ide.password_self_set'`).Scan(&actor, &action); err != nil || actor != "user:1" {
		t.Fatal("wrong derived audit actor", err)
	}
	if err = e.f.e.db.Ping(); err != nil {
		t.Fatal("job closed borrowed pool")
	}
}
func TestOwnPasswordJobReauthenticationAndFailurePhases(t *testing.T) {
	for _, kind := range []string{"nil", "current-password", "session-revision", "suspended", "confirmation", "bad-new-password", "audit-abort", "restart-failure"} {
		t.Run(kind, func(t *testing.T) {
			e := newOwnJobEnv(t)
			auth := OwnPasswordJobAuthorizer(e.authorize)
			password := "ChosenSynthetic24"
			switch kind {
			case "nil":
				auth = nil
			case "current-password":
				e.portalPassword = "wrong-current-password"
			case "session-revision":
				e.revision = "stale-suffix"
			case "suspended":
				bootstrapExec(t, e.f.e.db, `UPDATE main.users SET status='suspended'`)
			case "confirmation":
				auth = func(c context.Context, a OwnPasswordJobAuthContext, id int64, name string) error {
					if err := e.authorize(c, a, id, name); err != nil {
						return err
					}
					return ErrOwnPasswordConfirmation
				}
			case "bad-new-password":
				password = "short1"
			case "audit-abort":
				bootstrapExec(t, e.f.e.db, `CREATE TRIGGER own_abort BEFORE INSERT ON main.audit_log WHEN NEW.action='ide.password_self_set' BEGIN SELECT RAISE(ABORT,'synthetic');END`)
			case "restart-failure":
				e.f.host.fail = true
			}
			r, err := runOwnPasswordJob(context.Background(), e.path, 1, "alice", password, auth, e.deps)
			if err == nil || r.FailureCode() == "" {
				t.Fatal("failure became success", kind, r, err)
			}
			hash, _, temp := adminResetStored(t, e.f)
			switch kind {
			case "restart-failure":
				if !errors.Is(err, ErrPasswordRestartPending) || !r.Stored() || r.Restarted() || temp != 0 || hash == "original-hash" {
					t.Fatal("saved pending state lost", r, err)
				}
			case "audit-abort":
				if !errors.Is(err, ErrPasswordPersistence) || r.Stored() || hash != "original-hash" || e.f.host.calls != 0 {
					t.Fatal("partial/rollback misclassified", r, err)
				}
			default:
				if r.Stored() || hash != "original-hash" || e.f.host.calls != 0 {
					t.Fatal("rejected request changed IDE password", r, err)
				}
			}
		})
	}
}
func TestOwnPasswordJobPortalByteTruncationAndNoAdminRevision(t *testing.T) {
	e := newOwnJobEnv(t)
	for _, password := range []string{strings.Repeat("x", 72) + "ignored-tail", strings.Repeat("x", 71) + "汉字-tail"} {
		b := []byte(password)
		hash, err := bcrypt.GenerateFromPassword(b[:72], bcrypt.MinCost)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = e.f.e.db.Exec(`UPDATE main.users SET password_hash=?`, string(hash)); err != nil {
			t.Fatal(err)
		}
		a := OwnPasswordJobAuthContext{db: e.f.e.db}
		if err = a.RequireCurrentUser(context.Background(), 1, "alice", ownPasswordRevision(string(hash)), password); err != nil {
			t.Fatal("canonical72byte current-password compatibility", err)
		}
	}
}
