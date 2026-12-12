//go:build linux

package ide

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"testing"
)

func serviceCallerProgram(t *testing.T) resetCallerProgram {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "TestServiceJobProgram-")
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(dir); err != nil {
			t.Error(err)
		}
	})
	p, h := provisionJobTestProgram(t, dir, "ide-service-job")
	return resetCallerProgram{p, h}
}
func serviceCallerFixture(t *testing.T, program resetCallerProgram) (*ServiceJobCaller, *serviceJobEnv) {
	t.Helper()
	e := newServiceJobEnv(t)
	auth := func(c context.Context, id int64, name, actor, action string) (ServiceJobRequestData, error) {
		a := PasswordResetJobAuthContext{db: e.e.f.e.db}
		if err := a.RequireCurrentAdmin(c, 7, "admin", 3); err != nil {
			return ServiceJobRequestData{}, err
		}
		return ServiceJobRequestData{AdminID: 7, AdminRevision: 3, Cookie: "synthetic-session", CSRF: "synthetic-csrf", Action: action}, nil
	}
	p, err := NewServiceJobCaller(e.e.f.s.Service, e.e.f.e.db, &ServiceJobCallerOptions{Enabled: true, JobPath: program.path, JobSHA256: program.digest, ConfigPath: e.path, Authorize: auth})
	if err != nil {
		t.Fatal(err)
	}
	p.uid = func() int { return e.e.f.e.home.UID }
	p.observer = NewSystemd(e.runner)
	return p, e
}
func serviceReplyBytes(t *testing.T, r ServiceJobResult, err error) []byte {
	t.Helper()
	v := serviceJobReply{Protocol: ServiceJobProtocol, UserID: r.UserID(), Action: r.Action(), Attempted: r.Attempted(), State: r.ObservedState(), Unknown: r.OutcomeUnknown(), Cleanup: r.CleanupPending(), Failure: r.FailureCode()}
	if err != nil {
		v.Error = "service_job_incomplete"
	}
	b, e := json.Marshal(v)
	if e != nil {
		t.Fatal(e)
	}
	return b
}
func TestServiceJobCallerIndependentlyObservesState(t *testing.T) {
	program := serviceCallerProgram(t)
	for _, kind := range []string{"actual-start", "actual-inactive-stop", "forged-start", "forged-stop", "unknown"} {
		t.Run(kind, func(t *testing.T) {
			p, e := serviceCallerFixture(t, program)
			action := "start"
			runs := 0
			if kind == "actual-inactive-stop" || kind == "forged-stop" {
				action = "stop"
				e.runner.state = "active"
			}
			if kind == "actual-inactive-stop" {
				p.service.Enabled = false
				e.cfg.IDEEnabled = false
				e.manifest(t)
				p.config = e.path
				bootstrapExec(t, e.e.f.e.db, `UPDATE main.users SET status='suspended',expires_at=1,ssh_access=0;DELETE FROM main.gateway_keys`)
			}
			p.run = func(c context.Context, _ string, args []string, packet []byte) ([]byte, int, bool, bool, bool) {
				runs++
				if len(args) != 10 {
					t.Fatal("arbitrary unit/command arguments")
				}
				var data map[string]any
				if json.Unmarshal(packet, &data) != nil || len(data) != 5 || data["action"] != action {
					t.Fatal("intent packet binding")
				}
				if kind == "unknown" {
					return nil, -1, true, true, true
				}
				if kind == "forged-start" || kind == "forged-stop" {
					return serviceReplyBytes(t, ServiceJobResult{userID: 1, action: action, state: serviceJobDesired(action), attempted: true}, nil), 0, true, false, false
				}
				r, err := runServiceJob(c, e.path, 1, "alice", "admin", action, e.authorize, e.deps)
				code := 0
				if err != nil {
					code = 1
				}
				return serviceReplyBytes(t, r, err), code, true, false, false
			}
			r, err := p.Control(context.Background(), 1, "alice", "admin", action)
			if runs != 1 {
				t.Fatal("automatic replay")
			}
			if kind == "actual-start" || kind == "actual-inactive-stop" {
				if err != nil || r.ObservedState() != serviceJobDesired(action) {
					t.Fatal("actual operation not observed", r, err)
				}
			} else if !errors.Is(err, ErrServiceJobUnknown) || !r.OutcomeUnknown() {
				t.Fatal("receipt assumed state", r, err)
			}
		})
	}
}
func TestServiceJobCallerDefaultOFFAndStrictWire(t *testing.T) {
	p, err := NewServiceJobCaller(nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = p.Control(context.Background(), 1, "alice", "admin", "stop"); !errors.Is(err, ErrDisabled) {
		t.Fatal("OFF effect")
	}
	if _, err = NewServiceJobCaller(nil, nil, &ServiceJobCallerOptions{Enabled: true}); !errors.Is(err, ErrAdminResetAuthorization) {
		t.Fatal("actor became auth")
	}
	b := []byte(`{"protocol":"openwises-ide-service-job-v1","user_id":1,"action":"stop","attempted":true,"observed_state":"inactive","outcome_unknown":false,"cleanup_pending":false,"failure":""}`)
	if _, err = decodeServiceJobReply(b, 0, 1, "stop"); err != nil {
		t.Fatal("actual command wire", err)
	}
	if _, err = decodeServiceJobReply(b, 0, 1, "start"); err == nil {
		t.Fatal("wrong action receipt accepted")
	}
	if serviceJobAction("enable") || serviceJobAction("restart") || serviceJobAction("remove") {
		t.Fatal("scope expanded")
	}
}
