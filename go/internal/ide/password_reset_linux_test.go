//go:build linux

package ide

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
	"openwises/platform/internal/runtimes"
)

type adminResetRecordedHost struct {
	t      *testing.T
	calls  int
	before func()
	fail   bool
}

func (h *adminResetRecordedHost) Run(_ context.Context, program string, args ...string) ([]byte, error) {
	h.calls++
	if program != "/usr/bin/sudo" || !reflect.DeepEqual(args, []string{"-n", "/usr/bin/systemctl", "restart", "code-server@u_alice.service"}) {
		h.t.Fatal("unexpected recorded restart argv")
	}
	if h.before != nil {
		h.before()
	}
	if h.fail {
		return nil, errors.New("private recorded host error must not escape")
	}
	return nil, nil
}

type adminResetFixture struct {
	e         *provisionJobEnv
	s         *AdminPasswordResetter
	host      *adminResetRecordedHost
	auth      int
	oldConfig []byte
}

func newAdminResetFixture(t *testing.T) *adminResetFixture {
	t.Helper()
	e := provisionJobFixture(t, false)
	if _, err := e.db.Exec(`PRAGMA foreign_keys=ON;INSERT INTO main.ide_access VALUES(1,19001,'original-hash',NULL,0,10)`); err != nil {
		t.Fatal(err)
	}
	if _, err := runtimes.ApplyCodeServerConfig(runtimes.CodeServerConfigRequest{Root: e.home.Path, OwnerUID: e.home.UID, OwnerGID: e.home.GID, Bind: "127.0.0.1", Port: 19001, Password: "OriginalSynthetic23"}); err != nil {
		t.Fatal(err)
	}
	// An IDE provisioned before the portal sign-in still has a password
	// config; the reset rewrites it to auth: none.
	legacy := "bind-addr: 127.0.0.1:19001\nauth: password\npassword: \"OriginalSynthetic23\"\ncert: false\ndisable-telemetry: true\ndisable-update-check: true\nenable-remote-storage: true\napp-name: OpenWises\n"
	if err := os.WriteFile(filepath.Join(e.home.Path, runtimes.CodeServerConfigPath), []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}
	f := &adminResetFixture{e: e, host: &adminResetRecordedHost{t: t}}
	f.s = &AdminPasswordResetter{Service: &Service{Enabled: true, Repo: SQLRepository{DB: e.db}, Now: func() time.Time { return time.Unix(100, 0) }}, DB: e.db, DataDirectory: e.dir, ConfigDirectory: e.configDir, OwnerUID: e.home.UID, Bind: "127.0.0.1", Home: e.deps.lookup, Restart: NewSystemd(f.host).RestartAfterPasswordChange, lockRoot: e.deps.root}
	f.s.AdminAuthorize = func(_ context.Context, id int64, name, actor string) error {
		f.auth++
		if id != 1 || name != "alice" || actor != "admin:synthetic" {
			return errors.New("not current recorded administrator")
		}
		return nil
	}
	var err error
	f.oldConfig, err = os.ReadFile(filepath.Join(e.home.Path, runtimes.CodeServerConfigPath))
	if err != nil {
		t.Fatal(err)
	}
	return f
}
func adminResetStored(t *testing.T, f *adminResetFixture) (string, []byte, int) {
	t.Helper()
	var hash string
	var cipher []byte
	var temp int
	if err := f.e.db.QueryRow(`SELECT pw_hash,secret_enc,temp FROM main.ide_access WHERE user_id=1`).Scan(&hash, &cipher, &temp); err != nil {
		t.Fatal(err)
	}
	return hash, cipher, temp
}
func adminResetNoSecret(t *testing.T, r AdminPasswordResetResult, err error) {
	t.Helper()
	if r.TemporaryPassword() != "" {
		t.Fatal("error returned sensitive result")
	}
	if err == nil {
		t.Fatal("expected failure")
	}
	if strings.Contains(err.Error(), "private recorded") {
		t.Fatal("raw dependency error escaped")
	}
}
func TestAdminResetActualPrivateSaveBeforeRecordedRestart(t *testing.T) {
	f := newAdminResetFixture(t)
	f.host.before = func() {
		// A distinct real SQLite connection observes COMMIT before the host call.
		probe, err := sql.Open("sqlite", filepath.Join(f.e.dir, "platform.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer probe.Close()
		var hash, kind string
		var cipher []byte
		var temp int
		if err = probe.QueryRow(`SELECT pw_hash,secret_enc,temp,typeof(secret_enc) FROM main.ide_access WHERE user_id=1`).Scan(&hash, &cipher, &temp, &kind); err != nil || temp != 1 || kind != "blob" || hash == "original-hash" {
			t.Fatal("restart preceded durable password state", err)
		}
		crypto, err := readProvisionJobCrypto(f.e.configDir, f.e.home.UID)
		if err != nil {
			t.Fatal(err)
		}
		plain, err := crypto.decrypt(string(cipher))
		if err != nil || bcrypt.CompareHashAndPassword([]byte(hash), []byte(plain)) != nil {
			t.Fatal("real encrypted password/hash mismatch")
		}
		if _, err = readAdminResetConfig(f.e.home, plain); err != nil {
			t.Fatal("actual private YAML differs before restart")
		}
	}
	r, err := f.s.AdminReset(context.Background(), 1, "alice", "admin:synthetic")
	if err != nil || !r.Attempted() || !r.ConfigChanged() || !r.Stored() || !r.Restarted() || r.OutcomeUnknown() || r.UserID() != 1 || r.Port() != 19001 || f.auth != 1 || f.host.calls != 1 {
		t.Fatal("admin reset primary path", r, err)
	}
	plain := r.TemporaryPassword()
	if validateOwnPassword(plain) != nil || plain == "OriginalSynthetic23" {
		t.Fatal("fresh valid temporary password missing")
	}
	hash, cipher, temp := adminResetStored(t, f)
	if temp != 1 || bcrypt.CompareHashAndPassword([]byte(hash), []byte(plain)) != nil {
		t.Fatal("new temporary hash not persisted")
	}
	if cost, err := bcrypt.Cost([]byte(hash)); err != nil || cost != 12 {
		t.Fatal("bcrypt source cost changed")
	}
	crypto, err := readProvisionJobCrypto(f.e.configDir, f.e.home.UID)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := crypto.decrypt(string(cipher)); err != nil || got != plain || bytes.Contains(cipher, []byte(plain)) {
		t.Fatal("real service crypto persistence mismatch")
	}
	var count int
	if err = f.e.db.QueryRow(`SELECT COUNT(*) FROM main.audit_log WHERE actor='admin:synthetic' AND action='ide.password_reset' AND target='alice'`).Scan(&count); err != nil || count != 1 {
		t.Fatal("reset audit missing")
	}
	for _, v := range []any{r, &r, f.s} {
		encoded, _ := json.Marshal(v)
		if strings.Contains(fmt.Sprintf("%v %+v %#v", v, v, v), plain) || bytes.Contains(encoded, []byte(plain)) {
			t.Fatal("implicit result formatting leaked password")
		}
	}
	info, err := os.Lstat(filepath.Join(f.e.home.Path, runtimes.CodeServerConfigPath))
	if err != nil || !ownPasswordPrivate(info, f.e.home, false) {
		t.Fatal("private config ownership/mode changed")
	}
}

func TestAdminResetAuthorizationBindingAndSharedLocks(t *testing.T) {
	for _, kind := range []string{"nilAuth", "denied", "disabled", "wrongName", "noIDE", "noKey", "suspended", "lateKey", "configSymlink", "masterSymlink", "foreignDB", "physicalLock", "provisionLock"} {
		t.Run(kind, func(t *testing.T) {
			f := newAdminResetFixture(t)
			name := "alice"
			switch kind {
			case "nilAuth":
				f.s.AdminAuthorize = nil
			case "denied":
				f.s.AdminAuthorize = func(context.Context, int64, string, string) error { return errors.New("private denial") }
				if err := os.Rename(f.e.configDir, f.e.configDir+".held"); err != nil {
					t.Fatal(err)
				}
			case "disabled":
				f.s.Service.Enabled = false
			case "wrongName":
				name = "other"
			case "noIDE":
				if _, err := f.e.db.Exec(`DELETE FROM main.ide_access`); err != nil {
					t.Fatal(err)
				}
			case "noKey":
				if _, err := f.e.db.Exec(`UPDATE main.gateway_keys SET key_id=''`); err != nil {
					t.Fatal(err)
				}
			case "suspended":
				if _, err := f.e.db.Exec(`UPDATE main.users SET status='suspended'`); err != nil {
					t.Fatal(err)
				}
			case "lateKey":
				f.s.AdminAuthorize = func(context.Context, int64, string, string) error {
					_, err := f.e.db.Exec(`UPDATE main.gateway_keys SET key_id='replacement-id'`)
					return err
				}
			case "configSymlink":
				p := filepath.Join(f.e.home.Path, runtimes.CodeServerConfigPath)
				if err := os.Rename(p, p+".held"); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink("config.yaml.held", p); err != nil {
					t.Fatal(err)
				}
			case "masterSymlink":
				p := filepath.Join(f.e.configDir, "master.key")
				if err := os.Rename(p, p+".held"); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink("master.key.held", p); err != nil {
					t.Fatal(err)
				}
			case "foreignDB":
				f.s.DataDirectory = f.e.configDir
			case "physicalLock", "provisionLock":
				_, info, err := jobDataDirectory(f.e.dir, f.e.home.UID)
				if err != nil {
					t.Fatal(err)
				}
				if kind == "physicalLock" {
					held, err := extensionJobLock(f.e.deps.root, info, 1)
					if err != nil {
						t.Fatal(err)
					}
					defer held.Close()
				} else {
					if err := os.Mkdir(f.e.deps.root, 0700); err != nil {
						t.Fatal(err)
					}
					st := info.Sys().(*syscall.Stat_t)
					held, err := provisionLock(filepath.Join(f.e.deps.root, fmt.Sprintf("provision-%d-%d", st.Dev, st.Ino)), 1)
					if err != nil {
						t.Fatal(err)
					}
					defer held.Close()
				}
			}
			r, err := f.s.AdminReset(context.Background(), 1, name, "admin:synthetic")
			adminResetNoSecret(t, r, err)
			if r.Attempted() || r.ConfigChanged() || r.Stored() || f.host.calls != 0 {
				t.Fatal("refused reset caused writes/restart", r)
			}
			actual, err := os.ReadFile(filepath.Join(f.e.home.Path, runtimes.CodeServerConfigPath))
			if err != nil || !bytes.Equal(actual, f.oldConfig) {
				t.Fatal("refusal changed original config")
			}
			if kind != "noIDE" {
				hash, _, temp := adminResetStored(t, f)
				if hash != "original-hash" || temp != 0 {
					t.Fatal("refusal changed password row")
				}
			}
		})
	}
}

func TestAdminResetHonestFailureStates(t *testing.T) {
	for _, kind := range []string{"statementAbort", "commitRejected", "restartFailed", "lateAfterRestart"} {
		t.Run(kind, func(t *testing.T) {
			f := newAdminResetFixture(t)
			switch kind {
			case "statementAbort":
				if _, err := f.e.db.Exec(`CREATE TRIGGER reset_audit_abort BEFORE INSERT ON audit_log WHEN NEW.action='ide.password_reset' BEGIN SELECT RAISE(ABORT,'synthetic audit failure');END;`); err != nil {
					t.Fatal(err)
				}
			case "commitRejected":
				if _, err := f.e.db.Exec(`CREATE TABLE reset_parent(id INTEGER PRIMARY KEY);CREATE TABLE reset_child(id INTEGER REFERENCES reset_parent(id) DEFERRABLE INITIALLY DEFERRED);CREATE TRIGGER reset_deferred AFTER UPDATE ON ide_access BEGIN INSERT INTO reset_child VALUES(99);END;`); err != nil {
					t.Fatal(err)
				}
			case "restartFailed":
				f.host.fail = true
			case "lateAfterRestart":
				f.host.before = func() {
					if _, err := f.e.db.Exec(`UPDATE main.gateway_keys SET key_id='late-replacement'`); err != nil {
						t.Fatal(err)
					}
				}
			}
			r, err := f.s.AdminReset(context.Background(), 1, "alice", "admin:synthetic")
			adminResetNoSecret(t, r, err)
			if !r.Attempted() || !r.ConfigChanged() {
				t.Fatal("partial file effect hidden", r, err)
			}
			hash, _, temp := adminResetStored(t, f)
			switch kind {
			case "statementAbort":
				if !errors.Is(err, ErrAdminResetPartial) || r.Stored() || r.OutcomeUnknown() || f.host.calls != 0 || hash != "original-hash" || temp != 0 {
					t.Fatal("statement rollback/partial classification", r, err)
				}
			case "commitRejected":
				if !errors.Is(err, ErrAdminResetUnknown) || !r.OutcomeUnknown() || r.Stored() || f.host.calls != 0 || hash != "original-hash" || temp != 0 {
					t.Fatal("actual COMMIT rejection classification", r, err)
				}
			case "restartFailed":
				if !errors.Is(err, ErrAdminResetStartPending) || !r.Stored() || r.Restarted() || r.OutcomeUnknown() || f.host.calls != 1 || temp != 1 {
					t.Fatal("committed restart failure lost", r, err)
				}
			case "lateAfterRestart":
				if !errors.Is(err, ErrAdminResetUnknown) || !r.Stored() || !r.Restarted() || !r.OutcomeUnknown() || f.host.calls != 1 {
					t.Fatal("late binding change returned secret", r, err)
				}
			}
		})
	}
}
