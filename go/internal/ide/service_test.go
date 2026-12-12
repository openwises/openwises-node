package ide

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"
)

type repositoryFake struct {
	u User
	a Access
}

func (r *repositoryFake) User(context.Context, int64) (User, error)  { return r.u, nil }
func (r *repositoryFake) IDE(context.Context, int64) (Access, error) { return r.a, nil }

type hostFake struct {
	calls    []string
	failStop bool
}

func (h *hostFake) Service(_ context.Context, v, u string) (string, error) {
	h.calls = append(h.calls, v+":"+u)
	if v == "stop" && h.failStop {
		return "", ErrService
	}
	return "active", nil
}

type configureFunc func(context.Context, int64, string) error

func (f configureFunc) ConfigureExisting(c context.Context, i int64, u string) error {
	return f(c, i, u)
}
func fixture() (*Service, *repositoryFake, *hostFake) {
	r := &repositoryFake{u: User{ID: 1, Username: "alice", Status: "active", ExpiresAt: 200, PlanSSH: true, GatewayKey: true}, a: Access{Port: 10001}}
	h := &hostFake{}
	s := &Service{Repo: r, Host: h, Enabled: true, Now: func() time.Time { return time.Unix(100, 0) }, Configurer: configureFunc(func(context.Context, int64, string) error { return nil })}
	return s, r, h
}
func TestLifecycleUsesCurrentIdentityAndExplicitActions(t *testing.T) {
	s, r, h := fixture()
	if e := s.StartExplicit(context.Background(), 1); e != nil {
		t.Fatal(e)
	}
	if !reflect.DeepEqual(h.calls, []string{"enable:u_alice", "start:u_alice"}) {
		t.Fatal(h.calls)
	}
	h.calls = nil
	r.u.Status = "suspended"
	h.failStop = true
	if !errors.Is(s.StopExplicit(context.Background(), 1), ErrService) {
		t.Fatal("stop failure missing")
	}
	if !reflect.DeepEqual(h.calls, []string{"stop:u_alice", "disable:u_alice"}) {
		t.Fatal(h.calls)
	}
}
func TestAllStartGatesDenyBeforeEffects(t *testing.T) {
	for _, name := range []string{"disabled", "invited", "expired", "suspended", "deleted", "no_ssh", "no_key", "no_configurer"} {
		t.Run(name, func(t *testing.T) {
			s, r, h := fixture()
			switch name {
			case "disabled":
				s.Enabled = false
			case "invited", "suspended", "deleted":
				r.u.Status = name
			case "expired":
				r.u.ExpiresAt = 100
			case "no_ssh":
				r.u.PlanSSH = false
			case "no_key":
				r.u.GatewayKey = false
			case "no_configurer":
				s.Configurer = nil
			}
			if e := s.StartExplicit(context.Background(), 1); e == nil {
				t.Fatal("unexpected start")
			}
			if len(h.calls) != 0 {
				t.Fatal(h.calls)
			}
		})
	}
}
func TestConfigureCannotRaceRevocationIntoStart(t *testing.T) {
	for _, name := range []string{"key", "username", "port", "expiry"} {
		t.Run(name, func(t *testing.T) {
			s, r, h := fixture()
			s.Configurer = configureFunc(func(context.Context, int64, string) error {
				switch name {
				case "key":
					r.u.GatewayKey = false
				case "username":
					r.u.Username = "other"
				case "port":
					r.a.Port++
				case "expiry":
					r.u.ExpiresAt = 99
				}
				return nil
			})
			if e := s.StartExplicit(context.Background(), 1); e == nil {
				t.Fatal("start survived changed binding")
			}
			if len(h.calls) != 0 {
				t.Fatal(h.calls)
			}
		})
	}
}

type runnerFake struct {
	calls  [][]string
	output []byte
	err    error
}

func (r *runnerFake) Run(_ context.Context, p string, a ...string) ([]byte, error) {
	r.calls = append(r.calls, append([]string{p}, a...))
	return r.output, r.err
}
func TestSystemdUsesFixedArgvAndSanitizesFailure(t *testing.T) {
	r := &runnerFake{output: []byte("inactive\n"), err: errors.New("exit3 private stderr")}
	h := NewSystemd(r)
	state, e := h.Service(context.Background(), "is-active", "u_alice")
	if state != "inactive" || e != nil {
		t.Fatal(state, e)
	}
	want := []string{"/usr/bin/systemctl", "is-active", "code-server@u_alice.service"}
	if !reflect.DeepEqual(r.calls[0], want) {
		t.Fatal(r.calls)
	}
	_, e = h.Service(context.Background(), "start", "u_alice")
	if !errors.Is(e, ErrService) {
		t.Fatal(e)
	}
	if !reflect.DeepEqual(r.calls[1], []string{"/usr/bin/sudo", "-n", "/usr/bin/systemctl", "start", "code-server@u_alice.service"}) {
		t.Fatal(r.calls)
	}
	n := len(r.calls)
	for _, p := range [][2]string{{"restart", "u_alice"}, {"start", "u_x;bad"}, {"start", "u_../etc"}} {
		if _, e = h.Service(context.Background(), p[0], p[1]); e == nil {
			t.Fatal(p)
		}
	}
	if len(r.calls) != n {
		t.Fatal("invalid command executed")
	}
}

func TestPasswordRestartRemainsExplicitFixedOperation(t *testing.T) {
	r := &runnerFake{}
	h := NewSystemd(r)
	if e := h.RestartAfterPasswordChange(context.Background(), "u_alice"); e != nil {
		t.Fatal(e)
	}
	if !reflect.DeepEqual(r.calls, [][]string{{"/usr/bin/sudo", "-n", "/usr/bin/systemctl", "restart", "code-server@u_alice.service"}}) {
		t.Fatal(r.calls)
	}
	if _, e := h.Service(context.Background(), "restart", "u_alice"); e == nil {
		t.Fatal("generic restart allowed")
	}
	if e := h.RestartAfterPasswordChange(context.Background(), "u_../bad"); e == nil {
		t.Fatal("invalid identity allowed")
	}
	if len(r.calls) != 1 {
		t.Fatal("unexpected process")
	}
	r.err = errors.New("synthetic sensitive callback detail")
	if e := h.RestartAfterPasswordChange(context.Background(), "u_alice"); e != ErrService {
		t.Fatal(e)
	}
}
