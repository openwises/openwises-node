//go:build linux

package ide

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

type serviceRecordedRunner struct {
	t            *testing.T
	calls        []string
	state        string
	fail         string
	noTransition bool
	before       func(string)
}

func (r *serviceRecordedRunner) Run(_ context.Context, program string, args ...string) ([]byte, error) {
	r.t.Helper()
	var verb string
	if program == "/usr/bin/systemctl" && len(args) == 2 {
		verb = args[0]
	} else if program == "/usr/bin/sudo" && len(args) == 4 && args[0] == "-n" && args[1] == "/usr/bin/systemctl" {
		verb = args[2]
	} else {
		r.t.Fatal("unexpected fixed program/argv")
	}
	if args[len(args)-1] != "code-server@u_alice.service" {
		r.t.Fatal("unit was not derived from real current user")
	}
	r.calls = append(r.calls, verb)
	if r.before != nil {
		r.before(verb)
	}
	if verb == "is-active" {
		return []byte(r.state + "\n"), nil
	}
	if verb == r.fail {
		return nil, errors.New("recorded systemd private error")
	}
	if !r.noTransition {
		if verb == "start" {
			r.state = "active"
		}
		if verb == "stop" {
			r.state = "inactive"
		}
	}
	return nil, nil
}

type serviceJobEnv struct {
	e         *resetJobEnv
	cfg       ServiceJobConfiguration
	path      string
	deps      passwordResetJobDependencies
	runner    *serviceRecordedRunner
	authCalls int
}

func newServiceJobEnv(t *testing.T) *serviceJobEnv {
	t.Helper()
	e := newResetJobEnv(t)
	r := &serviceRecordedRunner{t: t, state: "inactive"}
	out := &serviceJobEnv{e: e, cfg: ServiceJobConfiguration{Protocol: ServiceJobProtocol, Enabled: true, IDEEnabled: true, ConfigDirectory: e.f.e.configDir, GatewayPublicURL: "https://gateway.example.com"}, deps: e.deps, runner: r}
	out.deps.runner = r
	out.manifest(t)
	return out
}
func (e *serviceJobEnv) manifest(t *testing.T) {
	t.Helper()
	raw, err := serviceJobConfigBytes(e.cfg)
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256(raw)
	e.path = filepath.Join(e.e.f.e.dir, serviceJobConfigPrefix+hex.EncodeToString(h[:])+".json")
	provisionJobTestWrite(t, e.path, raw, e.e.f.e.home.UID)
}

// Recorded request transport with actual current MAIN admin/revision checks;
// the separate command tests exercise real Signer and CSRF/action binding.
func (e *serviceJobEnv) authorize(c context.Context, a PasswordResetJobAuthContext, id int64, name, actor, action string) error {
	e.authCalls++
	if id != 1 || name != "alice" || actor != "admin" || !serviceJobAction(action) {
		return ErrAdminResetAuthorization
	}
	return a.RequireCurrentAdmin(c, 7, "admin", 3)
}
func TestServiceJobRealClaudeStartAndInactiveAllGroupStop(t *testing.T) {
	t.Run("claude-start", func(t *testing.T) {
		e := newServiceJobEnv(t)
		r, err := runServiceJob(context.Background(), e.path, 1, "alice", "admin", "start", e.authorize, e.deps)
		if err != nil || !r.Attempted() || r.ObservedState() != "active" || r.OutcomeUnknown() || !reflect.DeepEqual(e.runner.calls, []string{"enable", "start", "is-active"}) {
			t.Fatal("actual Claude start composition", r, err, e.runner.calls)
		}
		raw, err := os.ReadFile(filepath.Join(e.e.f.e.home.Path, ".claude", "settings.json"))
		if err != nil || !strings.Contains(string(raw), "synthetic-private-own-key") {
			t.Fatal("real profile writer omitted", err)
		}
	})
	for _, group := range []string{"claude", "codex", "all"} {
		t.Run("inactive-stop-"+group, func(t *testing.T) {
			e := newServiceJobEnv(t)
			e.cfg.IDEEnabled = false
			e.manifest(t)
			if _, err := e.e.f.e.db.Exec(`UPDATE main.users SET status='expired',expires_at=1,ssh_access=0,ugroup=?;DELETE FROM main.gateway_keys`, group); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(filepath.Join(e.e.f.e.configDir, "master.key")); err != nil {
				t.Fatal(err)
			}
			e.runner.state = "active"
			r, err := runServiceJob(context.Background(), e.path, 1, "alice", "admin", "stop", e.authorize, e.deps)
			if err != nil || r.ObservedState() != "inactive" || !reflect.DeepEqual(e.runner.calls, []string{"stop", "disable", "is-active"}) {
				t.Fatal("inactive cleanup denied", r, err, e.runner.calls)
			}
		})
	}
}
func TestServiceJobNoFabricatedStartOrObservation(t *testing.T) {
	for _, kind := range []string{"nil-auth", "wrong-admin-revision", "disabled-job", "expired-start", "all-dependency", "stop-failure", "state-did-not-change", "binding-drift"} {
		t.Run(kind, func(t *testing.T) {
			e := newServiceJobEnv(t)
			action := "start"
			auth := ServiceJobAuthorizer(e.authorize)
			lookups := 0
			lookup := e.deps.lookup
			e.deps.lookup = func(n string) (ManagedHome, error) { lookups++; return lookup(n) }
			switch kind {
			case "nil-auth":
				auth = nil
			case "wrong-admin-revision":
				bootstrapExec(t, e.e.f.e.db, `UPDATE main.admin_recovery_accounts SET revision=4`)
			case "disabled-job":
				e.cfg.Enabled = false
				e.manifest(t)
			case "expired-start":
				bootstrapExec(t, e.e.f.e.db, `UPDATE main.users SET expires_at=1`)
			case "all-dependency":
				// Claude stays mandatory for "all": no key, no start.
				if _, err := e.e.f.e.db.Exec(`UPDATE main.users SET ugroup=?`, "all"); err != nil {
					t.Fatal(err)
				}
				if err := os.Remove(filepath.Join(e.e.f.e.configDir, "master.key")); err != nil {
					t.Fatal(err)
				}
			case "stop-failure":
				action = "stop"
				e.runner.state = "active"
				e.runner.fail = "stop"
			case "state-did-not-change":
				e.runner.noTransition = true
			case "binding-drift":
				e.runner.before = func(v string) {
					if v == "start" {
						bootstrapExec(t, e.e.f.e.db, `UPDATE main.ide_access SET port=19002`)
					}
				}
			}
			r, err := runServiceJob(context.Background(), e.path, 1, "alice", "admin", action, auth, e.deps)
			if err == nil {
				t.Fatal("bad dependency/state became success", kind, r)
			}
			switch kind {
			case "stop-failure":
				if !reflect.DeepEqual(e.runner.calls, []string{"stop", "disable", "is-active"}) || !r.OutcomeUnknown() {
					t.Fatal("failure skipped disable/probe", r, e.runner.calls)
				}
			case "state-did-not-change", "binding-drift":
				if !errors.Is(err, ErrServiceJobUnknown) {
					t.Fatal("unproved state reported", r, err)
				}
			default:
				if len(e.runner.calls) != 0 || r.Attempted() {
					t.Fatal("denied before effect", r, e.runner.calls)
				}
			}
			_ = lookups
		})
	}
}
