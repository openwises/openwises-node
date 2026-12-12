package hub

// G5 D2b (Root 2026-11-05 15:02 UTC): a panic in any cleanup step of
// suspendPath (Registry.Suspend, Publisher.WithdrawCurrent,
// Tunnel.Suspend) must not escape Tick, must not prevent the later
// cleanup steps, Finish(false), or the next queued job. Source pin:
// website/instance_network_reports.py cd342157 lines 196-201 (inner
// try/except Exception: pass around the cleanup).

import (
	"errors"
	"fmt"
	"reflect"
	"testing"

	"openwises/platform/internal/connectivity"
)

type d2bRegistry struct {
	*g5Registry
	panicSuspend string
}

func (r *d2bRegistry) Suspend(instanceID, owner string) error {
	*r.log = append(*r.log, "registry.suspend:"+instanceID)
	if r.panicSuspend == instanceID {
		panic("registry suspend boom")
	}
	return nil
}

type d2bPublisher struct {
	log      *[]string
	panicFor string
}

func (p *d2bPublisher) Publish(instanceID, hostname, operation string, checked int64) error {
	return nil
}
func (p *d2bPublisher) Withdraw(instanceID, operation string) error { return nil }
func (p *d2bPublisher) WithdrawCurrent(instanceID, owner string) error {
	*p.log = append(*p.log, "publisher.withdraw:"+instanceID)
	if p.panicFor == instanceID {
		panic("withdraw boom")
	}
	return nil
}

type d2bTunnel struct {
	log      *[]string
	panicFor string
}

func (t *d2bTunnel) Ensure(row map[string]any, operation string) (map[string]any, error) {
	return map[string]any{}, nil
}
func (t *d2bTunnel) Suspend(instanceID, owner string) error {
	*t.log = append(*t.log, "tunnel.suspend:"+instanceID)
	if t.panicFor == instanceID {
		panic("tunnel suspend boom")
	}
	return nil
}
func (t *d2bTunnel) Usable(instanceID, hostname string) bool { return true }

var _ connectivity.TunnelPort = (*d2bTunnel)(nil)

// boundedTick runs Tick and converts an escaping panic into a value so a
// pre-fix failure is reported instead of crashing the test binary.
func boundedTick(s *ProviderScheduler, limit int) (res TickResult, err error, escaped any) {
	defer func() { escaped = recover() }()
	res, err = s.Tick(limit)
	return
}

func TestD2bCleanupPanicContained(t *testing.T) {
	steps := []string{"registry.suspend", "publisher.withdraw", "tunnel.suspend"}
	triggers := []string{"enroll_panic", "enroll_error", "consent_withdrawn"}
	for _, step := range steps {
		for _, trig := range triggers {
			t.Run(step+"/"+trig, func(t *testing.T) {
				w := newG5World(t)
				allowed := 1
				if trig == "consent_withdrawn" {
					allowed = 0
				}
				seedQueue(t, w.db, "inst-1", allowed, 1, "d1", "", w.now-10)
				seedQueue(t, w.db, "inst-2", 1, 1, "d2", "", w.now-10)
				base := &g5Registry{log: &w.log}
				switch trig {
				case "enroll_panic":
					base.panicFor = "inst-1"
				}
				reg := &d2bRegistry{g5Registry: base}
				pub := &d2bPublisher{log: &w.log}
				tun := &d2bTunnel{log: &w.log}
				switch step {
				case "registry.suspend":
					reg.panicSuspend = "inst-1"
				case "publisher.withdraw":
					pub.panicFor = "inst-1"
				case "tunnel.suspend":
					tun.panicFor = "inst-1"
				}
				var regIface SchedulerRegistry = reg
				if trig == "enroll_error" {
					regIface = &d2bErrRegistry{d2bRegistry: reg}
				}
				s, err := NewProviderScheduler(w.reports, regIface, pub, nil, g5Port{timeout: 3}, nil, tun, true)
				if err != nil {
					t.Fatal(err)
				}
				res, err, escaped := boundedTick(s, 10)
				if escaped != nil {
					t.Fatalf("panic escaped Tick: %v (calls %v)", escaped, w.log)
				}
				if err != nil || res.Processed != 2 || res.Published != 1 {
					t.Fatalf("tick = %+v %v calls=%v", res, err, w.log)
				}
				var pre []string
				if trig != "consent_withdrawn" {
					pre = []string{"enroll:inst-1:8.8.8.8"}
				}
				cleanup := suspendTriple("inst-1")
				if trig == "enroll_panic" {
					// #28 F3-a: process_panic without a known deny is
					// listing-only (L); the tunnel step is not called.
					cleanup = cleanup[:2]
				}
				want := append(append(pre, cleanup...), "enroll:inst-2:8.8.8.8", "reconcile:inst-2")
				if !reflect.DeepEqual(w.log, want) {
					t.Fatalf("calls = %v\nwant    %v", w.log, want)
				}
				pubSeq, _, attempts, _, lease := w.row(t, "inst-1")
				if pubSeq != 0 || attempts != 1 || lease.Valid {
					t.Fatalf("inst-1 not Finish(false): seq=%d attempts=%d lease=%v", pubSeq, attempts, lease)
				}
				if p, d, _, _, _ := w.row(t, "inst-2"); p != 1 || d != "d2" {
					t.Fatalf("inst-2 not published: %d %q", p, d)
				}
			})
		}
	}
}

// d2bErrRegistry returns an Enroll error for inst-1 (the normal failed-job
// path) and delegates everything else.
type d2bErrRegistry struct{ *d2bRegistry }

func (r *d2bErrRegistry) Enroll(instanceID, owner string, local []string, routerWAN, observedEgress *string, consent bool) (map[string]any, error) {
	if instanceID == "inst-1" {
		*r.log = append(*r.log, fmt.Sprintf("enroll:%s:%s", instanceID, local[0]))
		return nil, errors.New("enroll refused")
	}
	return r.d2bRegistry.Enroll(instanceID, owner, local, routerWAN, observedEgress, consent)
}

// All three cleanup steps panic for the same job: every step is still
// attempted, the job is finished false and the next job publishes.
func TestD2bAllCleanupStepsPanic(t *testing.T) {
	w := newG5World(t)
	seedQueue(t, w.db, "inst-1", 0, 1, "d1", "", w.now-10)
	seedQueue(t, w.db, "inst-2", 1, 1, "d2", "", w.now-10)
	reg := &d2bRegistry{g5Registry: &g5Registry{log: &w.log}, panicSuspend: "inst-1"}
	s, err := NewProviderScheduler(w.reports, reg, &d2bPublisher{log: &w.log, panicFor: "inst-1"}, nil, g5Port{timeout: 3}, nil,
		&d2bTunnel{log: &w.log, panicFor: "inst-1"}, true)
	if err != nil {
		t.Fatal(err)
	}
	res, err, escaped := boundedTick(s, 10)
	if escaped != nil || err != nil || res.Processed != 2 || res.Published != 1 {
		t.Fatalf("tick = %+v %v escaped=%v calls=%v", res, err, escaped, w.log)
	}
	want := append(suspendTriple("inst-1"), "enroll:inst-2:8.8.8.8", "reconcile:inst-2")
	if !reflect.DeepEqual(w.log, want) {
		t.Fatalf("calls = %v", w.log)
	}
}
