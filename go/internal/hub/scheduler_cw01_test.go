package hub

// Q19/CW01 (Gitea OpenWises/openwises#22): suspend/cleanup observability
// for ProviderScheduler. Every suspendPath entry records one fixed
// attempt line with a closed-enum reason; every failed cleanup step
// records one fixed failure line with reason, step and an error-vs-panic
// outcome. Lines carry only package constants: never a provider error,
// a panic value, an instance/owner/job/payload value or a credential.
// G5 D2b behaviour (every step runs, Finish(false), next job) is
// re-asserted here alongside every log assertion.
//
// The logger is installed per scheduler through reflection so this file
// compiles on the unmodified base and reports the missing seam as an
// assertion failure instead of a build failure. Capture is per test
// (a closure on that test's own scheduler); nothing global is used.

import (
	"fmt"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"openwises/platform/internal/connectivity"
)

const cwMarker = "CW01-SENSITIVE-MARKER-7f3a"

// cwBomb is used as a returned error and as a panic value. Any attempt
// to format it panics with the marker (fmt would then print the marker
// in a %!v(PANIC=...) string) and is counted.
type cwBomb struct{ touched *atomic.Int64 }

func (b *cwBomb) hit() string    { b.touched.Add(1); panic(cwMarker + " formatted") }
func (b *cwBomb) Error() string  { return b.hit() }
func (b *cwBomb) String() string { return b.hit() }
func (b *cwBomb) GoString() string {
	return b.hit()
}
func (b *cwBomb) Format(f fmt.State, c rune) { b.hit() }

type cwCapture struct {
	mu    sync.Mutex
	lines []string
	bad   []string
}

func (c *cwCapture) logf(format string, args ...any) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if format != "hub.scheduler.suspend reason=%s" && format != "hub.scheduler.cleanup_failed reason=%s step=%s outcome=%s" &&
		format != "hub.scheduler.cleanup_skipped reason=%s step=%s outcome=%s" {
		c.bad = append(c.bad, "non-fixed format")
		return
	}
	for _, a := range args {
		if reflect.TypeOf(a) != reflect.TypeOf("") {
			c.bad = append(c.bad, "non-string arg type")
			return
		}
	}
	c.lines = append(c.lines, fmt.Sprintf(format, args...))
}

func (c *cwCapture) snapshot() ([]string, []string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.lines...), append([]string(nil), c.bad...)
}

func cwInstall(t *testing.T, s *ProviderScheduler, fn func(string, ...any)) {
	t.Helper()
	m := reflect.ValueOf(s).MethodByName("SetLogger")
	if !m.IsValid() {
		t.Errorf("CW01 gap: ProviderScheduler.SetLogger seam absent (no suspend/cleanup observability)")
		return
	}
	m.Call([]reflect.Value{reflect.ValueOf(fn)})
}

type cwFail struct {
	id   string
	mode string // "error" or "panic"
}

type cwWorld struct {
	*g5World
	touched atomic.Int64
}

func (w *cwWorld) bomb() *cwBomb { return &cwBomb{touched: &w.touched} }

func (w *cwWorld) fail(f cwFail, id string) error {
	if f.id == "" || f.id != id {
		return nil
	}
	if f.mode == "panic" {
		panic(w.bomb())
	}
	return w.bomb()
}

type cwRegistry struct {
	w          *cwWorld
	enroll     cwFail
	reconcile  cwFail
	reconState string
	suspend    cwFail
}

func (r *cwRegistry) Enroll(instanceID, owner string, local []string, routerWAN, observedEgress *string, consent bool) (map[string]any, error) {
	r.w.log = append(r.w.log, "enroll:"+instanceID)
	if err := r.w.fail(r.enroll, instanceID); err != nil {
		return nil, err
	}
	return map[string]any{}, nil
}
func (r *cwRegistry) Reconcile(instanceID, owner string, ports connectivity.ReconcilePorts) (string, error) {
	r.w.log = append(r.w.log, "reconcile:"+instanceID)
	if err := r.w.fail(r.reconcile, instanceID); err != nil {
		return "", err
	}
	if r.reconState != "" {
		return r.reconState, nil
	}
	return "published", nil
}
func (r *cwRegistry) Suspend(instanceID, owner string) error {
	r.w.log = append(r.w.log, "registry.suspend:"+instanceID)
	return r.w.fail(r.suspend, instanceID)
}
func (r *cwRegistry) TouchPublication(instanceID, owner string) (map[string]any, error) {
	r.w.log = append(r.w.log, "touch:"+instanceID)
	return map[string]any{"hostname": "nvn.example.com"}, nil
}
func (r *cwRegistry) RouteMode() string { return "tunnel" }

type cwPublisher struct {
	w        *cwWorld
	withdraw cwFail
}

func (p *cwPublisher) Publish(instanceID, hostname, operation string, checked int64) error {
	return nil
}
func (p *cwPublisher) Withdraw(instanceID, operation string) error { return nil }
func (p *cwPublisher) WithdrawCurrent(instanceID, owner string) error {
	p.w.log = append(p.w.log, "publisher.withdraw:"+instanceID)
	return p.w.fail(p.withdraw, instanceID)
}

type cwTunnel struct {
	w       *cwWorld
	suspend cwFail
}

func (t *cwTunnel) Ensure(row map[string]any, operation string) (map[string]any, error) {
	return map[string]any{}, nil
}
func (t *cwTunnel) Suspend(instanceID, owner string) error {
	t.w.log = append(t.w.log, "tunnel.suspend:"+instanceID)
	return t.w.fail(t.suspend, instanceID)
}
func (t *cwTunnel) Usable(instanceID, hostname string) bool { return true }

func newCWWorld(t *testing.T) *cwWorld { return &cwWorld{g5World: newG5World(t)} }

func (w *cwWorld) sched(t *testing.T, reg *cwRegistry, pub *cwPublisher, tun *cwTunnel) *ProviderScheduler {
	t.Helper()
	reg.w, pub.w = w, w
	var tunnel SchedulerTunnel
	if tun != nil {
		tun.w = w
		tunnel = tun
	}
	s, err := NewProviderScheduler(w.reports, reg, pub, nil, g5Port{timeout: 3}, nil, tunnel, true)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func cwAttempt(reason string) string { return "hub.scheduler.suspend reason=" + reason }

// cwListingOnly reports whether a reason (with no known deny) is the
// #28 F3-a L path, whose tunnel step is skipped with a fixed line.
func cwListingOnly(reason string) bool {
	return reason == "payload_invalid" || reason == "process_panic"
}

func cwSkipped(reason string) string {
	return "hub.scheduler.cleanup_skipped reason=" + reason + " step=tunnel_suspend outcome=skipped_listing"
}
func cwFailed(reason, step, outcome string) string {
	return "hub.scheduler.cleanup_failed reason=" + reason + " step=" + step + " outcome=" + outcome
}

// cwCheckClean asserts nothing sensitive was formatted or logged.
func (w *cwWorld) cwCheckClean(t *testing.T, cap *cwCapture) {
	t.Helper()
	lines, bad := cap.snapshot()
	if len(bad) != 0 {
		t.Errorf("logger received non-fixed format/args: %v", bad)
	}
	if n := w.touched.Load(); n != 0 {
		t.Errorf("sensitive error/panic value was formatted %d times", n)
	}
	for _, l := range lines {
		for _, s := range []string{cwMarker, "inst-", "owner", "dev-", "order", "lic-", "8.8.8.8", "PANIC", "%!"} {
			if strings.Contains(l, s) {
				t.Errorf("log line %q carries forbidden %q", l, s)
			}
		}
	}
}

// cwFinishedFalse asserts inst-1 was Finish(false): not published, one
// attempt, lease released.
func (w *cwWorld) cwFinishedFalse(t *testing.T, id string) {
	t.Helper()
	pubSeq, pubDigest, attempts, _, lease := w.row(t, id)
	if pubSeq != 0 || pubDigest != "" || attempts != 1 || lease.Valid {
		t.Errorf("%s not Finish(false): seq=%d digest=%q attempts=%d lease=%v", id, pubSeq, pubDigest, attempts, lease)
	}
}

func cwEqual(t *testing.T, what string, got, want []string) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%s =\n  %q\nwant\n  %q", what, got, want)
	}
}

// Every existing suspendPath entry records exactly its fixed reason,
// the three cleanup steps run in order, and the job is Finish(false).
func TestCW01SuspendEntryReasons(t *testing.T) {
	triple := []string{"registry.suspend:inst-1", "publisher.withdraw:inst-1", "tunnel.suspend:inst-1"}
	cases := []struct {
		name    string
		allowed int
		seenAge int64 // seen_at = now - seenAge
		payload string
		reg     func(w *cwWorld) *cwRegistry
		pre     []string
		reason  string
	}{
		{"consent_not_allowed", 0, 10, "", func(w *cwWorld) *cwRegistry { return &cwRegistry{} }, nil, "consent_not_allowed"},
		{"consent_not_allowed_and_stale", 0, FreshnessWindow + 1, "", func(w *cwWorld) *cwRegistry { return &cwRegistry{} }, nil, "consent_not_allowed"},
		{"freshness_stale", 1, FreshnessWindow + 1, "", func(w *cwWorld) *cwRegistry { return &cwRegistry{} }, nil, "freshness_invalid"},
		{"freshness_future", 1, -1, "", func(w *cwWorld) *cwRegistry { return &cwRegistry{} }, nil, "freshness_invalid"},
		{"payload_invalid", 1, 10, "not-json", func(w *cwWorld) *cwRegistry { return &cwRegistry{} }, nil, "payload_invalid"},
		{"enroll_failed", 1, 10, "", func(w *cwWorld) *cwRegistry { return &cwRegistry{enroll: cwFail{"inst-1", "error"}} }, []string{"enroll:inst-1"}, "enroll_failed"},
		{"reconcile_failed", 1, 10, "", func(w *cwWorld) *cwRegistry { return &cwRegistry{reconcile: cwFail{"inst-1", "error"}} },
			[]string{"enroll:inst-1", "reconcile:inst-1"}, "reconcile_failed"},
		{"process_panic_enroll", 1, 10, "", func(w *cwWorld) *cwRegistry { return &cwRegistry{enroll: cwFail{"inst-1", "panic"}} }, []string{"enroll:inst-1"}, "process_panic"},
		{"process_panic_reconcile", 1, 10, "", func(w *cwWorld) *cwRegistry { return &cwRegistry{reconcile: cwFail{"inst-1", "panic"}} },
			[]string{"enroll:inst-1", "reconcile:inst-1"}, "process_panic"},
	}
	for _, c := range cases {
		c := c
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			w := newCWWorld(t)
			seedQueue(t, w.db, "inst-1", c.allowed, 1, "d1", "", w.now-c.seenAge)
			if c.payload != "" {
				execAll(t, w.db, `UPDATE instance_network_queue SET payload='`+c.payload+`' WHERE instance_id='inst-1'`)
			}
			s := w.sched(t, c.reg(w), &cwPublisher{}, &cwTunnel{})
			cap := &cwCapture{}
			cwInstall(t, s, cap.logf)
			res, err, escaped := boundedTick(s, 10)
			if escaped != nil || err != nil || res.Processed != 1 || res.Published != 0 {
				t.Fatalf("tick = %+v err=%v escaped=%v", res, err != nil, escaped != nil)
			}
			wantLines := []string{cwAttempt(c.reason)}
			cleanup := triple
			if cwListingOnly(c.reason) {
				cleanup, wantLines = triple[:2], append(wantLines, cwSkipped(c.reason))
			}
			cwEqual(t, "calls", w.log, append(append([]string(nil), c.pre...), cleanup...))
			lines, _ := cap.snapshot()
			cwEqual(t, "log lines", lines, wantLines)
			w.cwFinishedFalse(t, "inst-1")
			w.cwCheckClean(t, cap)
		})
	}
}

// Non-suspend outcomes (published, steady shortcut, reconcile pending)
// emit no log line at all: no false attempt or failure.
func TestCW01NoSuspendNoLog(t *testing.T) {
	cases := []struct {
		name       string
		published  string
		reg        *cwRegistry
		calls      []string
		published1 int
	}{
		{"published", "", &cwRegistry{}, []string{"enroll:inst-1", "reconcile:inst-1"}, 1},
		{"steady", "d1", &cwRegistry{}, []string{"touch:inst-1"}, 1},
		{"reconcile_pending", "", &cwRegistry{reconState: "pending"}, []string{"enroll:inst-1", "reconcile:inst-1"}, 0},
	}
	for _, c := range cases {
		c := c
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			w := newCWWorld(t)
			seedQueue(t, w.db, "inst-1", 1, 1, "d1", c.published, w.now-10)
			s := w.sched(t, c.reg, &cwPublisher{}, &cwTunnel{})
			cap := &cwCapture{}
			cwInstall(t, s, cap.logf)
			res, err, escaped := boundedTick(s, 10)
			if escaped != nil || err != nil || res.Processed != 1 || res.Published != c.published1 {
				t.Fatalf("tick = %+v err=%v escaped=%v", res, err != nil, escaped != nil)
			}
			cwEqual(t, "calls", w.log, c.calls)
			lines, _ := cap.snapshot()
			if len(lines) != 0 {
				t.Errorf("unexpected log lines %q", lines)
			}
			w.cwCheckClean(t, cap)
		})
	}
}

// An error or panic (carrying the sensitive bomb) in each cleanup step:
// the other steps still run in order, the failure is recorded with its
// fixed step and outcome, Finish(false), and the next job publishes in
// the same tick. Covered under three different entry reasons.
func TestCW01StepFailureMatrix(t *testing.T) {
	steps := []string{"registry_suspend", "publisher_withdraw", "tunnel_suspend"}
	modes := []string{"error", "panic"}
	triggers := []struct{ name, reason string }{
		{"consent", "consent_not_allowed"},
		{"enroll_error", "enroll_failed"},
		{"enroll_panic", "process_panic"},
	}
	for _, step := range steps {
		for _, mode := range modes {
			for _, trig := range triggers {
				step, mode, trig := step, mode, trig
				t.Run(step+"/"+mode+"/"+trig.name, func(t *testing.T) {
					t.Parallel()
					w := newCWWorld(t)
					allowed := 1
					if trig.name == "consent" {
						allowed = 0
					}
					seedQueue(t, w.db, "inst-1", allowed, 1, "d1", "", w.now-10)
					seedQueue(t, w.db, "inst-2", 1, 1, "d2", "", w.now-10)
					reg, pub, tun := &cwRegistry{}, &cwPublisher{}, &cwTunnel{}
					switch trig.name {
					case "enroll_error":
						reg.enroll = cwFail{"inst-1", "error"}
					case "enroll_panic":
						reg.enroll = cwFail{"inst-1", "panic"}
					}
					f := cwFail{"inst-1", mode}
					switch step {
					case "registry_suspend":
						reg.suspend = f
					case "publisher_withdraw":
						pub.withdraw = f
					case "tunnel_suspend":
						tun.suspend = f
					}
					s := w.sched(t, reg, pub, tun)
					cap := &cwCapture{}
					cwInstall(t, s, cap.logf)
					res, err, escaped := boundedTick(s, 10)
					if escaped != nil || err != nil || res.Processed != 2 || res.Published != 1 {
						t.Fatalf("tick = %+v err=%v escaped=%v", res, err != nil, escaped != nil)
					}
					var pre []string
					if trig.name != "consent" {
						pre = []string{"enroll:inst-1"}
					}
					cleanup := []string{"registry.suspend:inst-1", "publisher.withdraw:inst-1", "tunnel.suspend:inst-1"}
					wantLines := []string{cwAttempt(trig.reason), cwFailed(trig.reason, step, mode)}
					if cwListingOnly(trig.reason) {
						// #28 F3-a L: the tunnel step is skipped, so a
						// tunnel_suspend failure cannot occur.
						cleanup = cleanup[:2]
						wantLines = []string{cwAttempt(trig.reason)}
						if step != "tunnel_suspend" {
							wantLines = append(wantLines, cwFailed(trig.reason, step, mode))
						}
						wantLines = append(wantLines, cwSkipped(trig.reason))
					}
					want := append(append(pre, cleanup...), "enroll:inst-2", "reconcile:inst-2")
					cwEqual(t, "calls", w.log, want)
					lines, _ := cap.snapshot()
					cwEqual(t, "log lines", lines, wantLines)
					w.cwFinishedFalse(t, "inst-1")
					if p, d, _, _, _ := w.row(t, "inst-2"); p != 1 || d != "d2" {
						t.Errorf("inst-2 not published: %d %q", p, d)
					}
					w.cwCheckClean(t, cap)
				})
			}
		}
	}
}

// All three steps fail (mixed error/panic) for one job: three failure
// lines in step order, every step attempted, next job publishes.
func TestCW01AllStepsFailMixed(t *testing.T) {
	t.Parallel()
	w := newCWWorld(t)
	seedQueue(t, w.db, "inst-1", 1, 1, "d1", "", w.now-10)
	seedQueue(t, w.db, "inst-2", 1, 1, "d2", "", w.now-10)
	reg := &cwRegistry{reconcile: cwFail{"inst-1", "error"}, suspend: cwFail{"inst-1", "error"}}
	s := w.sched(t, reg, &cwPublisher{withdraw: cwFail{"inst-1", "panic"}}, &cwTunnel{suspend: cwFail{"inst-1", "error"}})
	cap := &cwCapture{}
	cwInstall(t, s, cap.logf)
	res, err, escaped := boundedTick(s, 10)
	if escaped != nil || err != nil || res.Processed != 2 || res.Published != 1 {
		t.Fatalf("tick = %+v err=%v escaped=%v", res, err != nil, escaped != nil)
	}
	cwEqual(t, "calls", w.log, []string{"enroll:inst-1", "reconcile:inst-1", "registry.suspend:inst-1", "publisher.withdraw:inst-1",
		"tunnel.suspend:inst-1", "enroll:inst-2", "reconcile:inst-2"})
	lines, _ := cap.snapshot()
	cwEqual(t, "log lines", lines, []string{
		cwAttempt("reconcile_failed"),
		cwFailed("reconcile_failed", "registry_suspend", "error"),
		cwFailed("reconcile_failed", "publisher_withdraw", "panic"),
		cwFailed("reconcile_failed", "tunnel_suspend", "error"),
	})
	w.cwFinishedFalse(t, "inst-1")
	w.cwCheckClean(t, cap)
}

// Tunnel=nil: only two cleanup steps run and only they can be recorded.
func TestCW01TunnelNil(t *testing.T) {
	for _, mode := range []string{"error", "panic"} {
		mode := mode
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			w := newCWWorld(t)
			seedQueue(t, w.db, "inst-1", 0, 1, "d1", "", w.now-10)
			seedQueue(t, w.db, "inst-2", 1, 1, "d2", "", w.now-10)
			s := w.sched(t, &cwRegistry{suspend: cwFail{"inst-1", mode}}, &cwPublisher{withdraw: cwFail{"inst-1", mode}}, nil)
			cap := &cwCapture{}
			cwInstall(t, s, cap.logf)
			res, err, escaped := boundedTick(s, 10)
			if escaped != nil || err != nil || res.Processed != 2 || res.Published != 1 {
				t.Fatalf("tick = %+v err=%v escaped=%v", res, err != nil, escaped != nil)
			}
			cwEqual(t, "calls", w.log, []string{"registry.suspend:inst-1", "publisher.withdraw:inst-1", "enroll:inst-2", "reconcile:inst-2"})
			lines, _ := cap.snapshot()
			cwEqual(t, "log lines", lines, []string{
				cwAttempt("consent_not_allowed"),
				cwFailed("consent_not_allowed", "registry_suspend", mode),
				cwFailed("consent_not_allowed", "publisher_withdraw", mode),
			})
			w.cwFinishedFalse(t, "inst-1")
			w.cwCheckClean(t, cap)
		})
	}
}

// A failing or panicking log sink never breaks cleanup: every step still
// runs, Finish(false), next job publishes, nothing escapes Tick.
func TestCW01SinkPanicDoesNotBreakCleanup(t *testing.T) {
	t.Parallel()
	w := newCWWorld(t)
	seedQueue(t, w.db, "inst-1", 1, 1, "d1", "", w.now-10)
	seedQueue(t, w.db, "inst-2", 1, 1, "d2", "", w.now-10)
	s := w.sched(t, &cwRegistry{enroll: cwFail{"inst-1", "panic"}, suspend: cwFail{"inst-1", "error"}},
		&cwPublisher{withdraw: cwFail{"inst-1", "panic"}}, &cwTunnel{})
	var sinkCalls atomic.Int64
	cwInstall(t, s, func(string, ...any) { sinkCalls.Add(1); panic("sink down") })
	res, err, escaped := boundedTick(s, 10)
	if escaped != nil || err != nil || res.Processed != 2 || res.Published != 1 {
		t.Fatalf("tick = %+v err=%v escaped=%v", res, err != nil, escaped != nil)
	}
	// #28 F3-a: process_panic without a known deny is L (no tunnel call).
	cwEqual(t, "calls", w.log, []string{"enroll:inst-1", "registry.suspend:inst-1", "publisher.withdraw:inst-1",
		"enroll:inst-2", "reconcile:inst-2"})
	if n := sinkCalls.Load(); n != 4 {
		t.Errorf("sink calls = %d, want 4 (attempt + 2 failures + skipped, each contained)", n)
	}
	w.cwFinishedFalse(t, "inst-1")
	if n := w.touched.Load(); n != 0 {
		t.Errorf("sensitive value formatted %d times", n)
	}
}

// With no logger installed (default) behaviour is unchanged and silent.
func TestCW01DefaultNilLogger(t *testing.T) {
	t.Parallel()
	w := newCWWorld(t)
	seedQueue(t, w.db, "inst-1", 1, 1, "d1", "", w.now-10)
	seedQueue(t, w.db, "inst-2", 1, 1, "d2", "", w.now-10)
	s := w.sched(t, &cwRegistry{enroll: cwFail{"inst-1", "error"}, suspend: cwFail{"inst-1", "panic"}}, &cwPublisher{}, &cwTunnel{})
	res, err, escaped := boundedTick(s, 10)
	if escaped != nil || err != nil || res.Processed != 2 || res.Published != 1 {
		t.Fatalf("tick = %+v err=%v escaped=%v", res, err != nil, escaped != nil)
	}
	cwEqual(t, "calls", w.log, []string{"enroll:inst-1", "registry.suspend:inst-1", "publisher.withdraw:inst-1",
		"tunnel.suspend:inst-1", "enroll:inst-2", "reconcile:inst-2"})
	w.cwFinishedFalse(t, "inst-1")
	if n := w.touched.Load(); n != 0 {
		t.Errorf("sensitive value formatted %d times", n)
	}
}
