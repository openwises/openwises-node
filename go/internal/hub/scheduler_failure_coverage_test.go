package hub

// G5 (Root 2026-11-05 14:42 UTC): incremental TEST-ONLY failure coverage
// for ProviderScheduler. Source pin: website/instance_network_reports.py
// class ProviderScheduler at cd3421579ad5167bf2697da23124e184890ebf51
// (parent of 61bab9d, which removed the Python), file sha256 380bf16d...
// Positive flow, steady shortcut, withdrawn consent and limit 0/26 are
// already covered by scheduler_test.go TestSchedulerFlow and are not
// repeated here. No runtime code is changed.

import (
	"database/sql"
	"errors"
	"math"
	"reflect"
	"strings"
	"testing"
	"time"

	"openwises/platform/internal/connectivity"
	"openwises/platform/internal/licensing"
)

type g5Registry struct {
	log         *[]string
	enrollErr   error
	enrollPanic bool
	panicFor    string
	reconcile   string
	reconErr    error
	touchErr    error
	touchPanic  bool
	touchNil    bool
	suspendErr  error
	mode        string
	onReconcile func()
}

func (r *g5Registry) Enroll(instanceID, owner string, local []string, routerWAN, observedEgress *string, consent bool) (map[string]any, error) {
	*r.log = append(*r.log, "enroll:"+instanceID+":"+strings.Join(local, ","))
	if r.enrollPanic || (r.panicFor != "" && r.panicFor == instanceID) {
		panic("enroll boom")
	}
	return map[string]any{}, r.enrollErr
}
func (r *g5Registry) Reconcile(instanceID, owner string, ports connectivity.ReconcilePorts) (string, error) {
	*r.log = append(*r.log, "reconcile:"+instanceID)
	if r.onReconcile != nil {
		r.onReconcile()
	}
	if r.reconErr != nil {
		return "", r.reconErr
	}
	if r.reconcile == "" {
		return "published", nil
	}
	return r.reconcile, nil
}
func (r *g5Registry) Suspend(instanceID, owner string) error {
	*r.log = append(*r.log, "registry.suspend:"+instanceID)
	return r.suspendErr
}
func (r *g5Registry) TouchPublication(instanceID, owner string) (map[string]any, error) {
	*r.log = append(*r.log, "touch:"+instanceID)
	if r.touchPanic {
		panic("touch boom")
	}
	if r.touchErr != nil {
		return nil, r.touchErr
	}
	if r.touchNil {
		return nil, nil
	}
	return map[string]any{"hostname": "nvn.example.com"}, nil
}
func (r *g5Registry) RouteMode() string {
	if r.mode == "" {
		return "tunnel"
	}
	return r.mode
}

type g5Publisher struct{ log *[]string }

func (p *g5Publisher) Publish(instanceID, hostname, operation string, checked int64) error {
	return nil
}
func (p *g5Publisher) Withdraw(instanceID, operation string) error { return nil }
func (p *g5Publisher) WithdrawCurrent(instanceID, owner string) error {
	*p.log = append(*p.log, "publisher.withdraw:"+instanceID)
	return nil
}

type g5Tunnel struct {
	log    *[]string
	usable bool
}

func (t *g5Tunnel) Ensure(row map[string]any, operation string) (map[string]any, error) {
	return map[string]any{}, nil
}
func (t *g5Tunnel) Suspend(instanceID, owner string) error {
	*t.log = append(*t.log, "tunnel.suspend:"+instanceID)
	return nil
}
func (t *g5Tunnel) Usable(instanceID, hostname string) bool {
	*t.log = append(*t.log, "usable:"+instanceID+":"+hostname)
	return t.usable
}

type g5Renewals struct {
	log    *[]string
	err    error
	limits []int
	hook   func()
}

func (r *g5Renewals) Tick(limit int) (int, error) {
	*r.log = append(*r.log, "renewals.tick")
	r.limits = append(r.limits, limit)
	if r.hook != nil {
		r.hook()
	}
	return 0, r.err
}

type g5Port struct{ timeout float64 }

func (p g5Port) Ensure(hostname, target, operation string) error { return nil }
func (p g5Port) Check(row map[string]any, challenge string) (map[string]any, error) {
	return map[string]any{}, nil
}
func (p g5Port) TimeoutSeconds() float64 { return p.timeout }

type g5World struct {
	db      *sql.DB
	fa      *fakeAccounts
	now     int64
	reports *NetworkReports
	log     []string
}

func newG5World(t *testing.T) *g5World {
	t.Helper()
	db, dsn := openTestDBPath(t)
	now := int64(1700000000)
	fa := &fakeAccounts{db: db, now: now}
	store := newTestStore(t, dsn, now)
	svc := &fakeService{store: store, owner: "owner-1", snapshot: &licensing.AuthoritySnapshot{
		Binding:  licensing.Binding{OwnerID: "owner-1", OrderID: "order-1", LicenseID: "lic-1", InstanceID: "inst-1"},
		Revision: 1, EntitlementEnd: now + 10000, Status: "active",
	}}
	reports, err := NewNetworkReports(svc, fa, true)
	if err != nil {
		t.Fatal(err)
	}
	execAll(t, db, `CREATE TABLE IF NOT EXISTS instance_registrations(
		issuer TEXT, site_id TEXT, instance_id TEXT, owner_id TEXT, order_id TEXT,
		license_id TEXT, device_id TEXT, binding_revision INTEGER)`)
	if err := reports.Initialize(); err != nil {
		t.Fatal(err)
	}
	return &g5World{db: db, fa: fa, now: now, reports: reports}
}

func (w *g5World) sched(t *testing.T, reg *g5Registry, tun *g5Tunnel, ren *g5Renewals) *ProviderScheduler {
	t.Helper()
	reg.log = &w.log
	var tunnel SchedulerTunnel
	if tun != nil {
		tun.log = &w.log
		tunnel = tun
	}
	var renewals Renewals
	if ren != nil {
		ren.log = &w.log
		renewals = ren
	}
	s, err := NewProviderScheduler(w.reports, reg, &g5Publisher{log: &w.log}, nil, g5Port{timeout: 3}, renewals, tunnel, true)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func (w *g5World) row(t *testing.T, id string) (pubSeq int64, pubDigest string, attempts, nextAt int64, lease sql.NullString) {
	t.Helper()
	if err := w.db.QueryRow(`SELECT published_sequence, published_digest, attempts, next_at, lease FROM instance_network_queue WHERE instance_id=?`, id).
		Scan(&pubSeq, &pubDigest, &attempts, &nextAt, &lease); err != nil {
		t.Fatal(err)
	}
	return
}

var suspendTriple = func(id string) []string {
	return []string{"registry.suspend:" + id, "publisher.withdraw:" + id, "tunnel.suspend:" + id}
}

// suspendListing is the #28 F3-a L path: listing withdraw only, no
// tunnel call (payload_invalid, process_panic without a known deny).
var suspendListing = func(id string) []string {
	return []string{"registry.suspend:" + id, "publisher.withdraw:" + id}
}

// Source tick: renewals.tick() runs BEFORE any claim, and its exception
// propagates out of tick with no job claimed.
func TestG5RenewalsErrorStopsBeforeClaim(t *testing.T) {
	w := newG5World(t)
	seedQueue(t, w.db, "inst-1", 1, 1, "d", "", w.now-10)
	boom := errors.New("renewals down")
	ren := &g5Renewals{err: boom}
	s := w.sched(t, &g5Registry{}, &g5Tunnel{usable: true}, ren)
	res, err := s.Tick(10)
	if !errors.Is(err, boom) || res != (TickResult{}) {
		t.Fatalf("tick = %+v %v", res, err)
	}
	if !reflect.DeepEqual(w.log, []string{"renewals.tick"}) {
		t.Fatalf("calls = %v", w.log)
	}
	_, _, attempts, nextAt, lease := w.row(t, "inst-1")
	if attempts != 0 || nextAt != 0 || lease.Valid {
		t.Fatalf("queue touched: attempts=%d next=%d lease=%v", attempts, nextAt, lease)
	}
	// Go passes an explicit renewals limit of 100; the source calls
	// renewals.tick() with its own default (contract Unavailable here).
	if !reflect.DeepEqual(ren.limits, []int{100}) {
		t.Fatalf("renewals limits = %v", ren.limits)
	}
}

// Renewals run first even on success, and a disabled scheduler calls nothing.
func TestG5RenewalsOrderAndDisabled(t *testing.T) {
	w := newG5World(t)
	seedQueue(t, w.db, "inst-1", 1, 1, "d", "", w.now-10)
	s := w.sched(t, &g5Registry{}, &g5Tunnel{usable: true}, &g5Renewals{})
	if _, err := s.Tick(1); err != nil {
		t.Fatal(err)
	}
	if len(w.log) == 0 || w.log[0] != "renewals.tick" {
		t.Fatalf("first call = %v", w.log)
	}
	w.log = nil
	s.Enabled = false
	if res, err := s.Tick(0); err != nil || res != (TickResult{}) || len(w.log) != 0 {
		t.Fatalf("disabled tick = %+v %v calls=%v", res, err, w.log)
	}
}

// Freshness window boundaries: age 0 and 600 proceed, 601 and a future
// report (age -1) take the suspend path with Finish(false).
func TestG5FreshnessBoundaries(t *testing.T) {
	cases := []struct {
		name    string
		age     int64
		publish bool
	}{{"age0", 0, true}, {"age600", 600, true}, {"age601", 601, false}, {"future1", -1, false}}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w := newG5World(t)
			seedQueue(t, w.db, "inst-1", 1, 1, "d", "", w.now-c.age)
			s := w.sched(t, &g5Registry{}, &g5Tunnel{usable: true}, nil)
			res, err := s.Tick(10)
			if err != nil || res.Processed != 1 {
				t.Fatalf("tick = %+v %v", res, err)
			}
			if c.publish {
				if res.Published != 1 || !reflect.DeepEqual(w.log, []string{"enroll:inst-1:8.8.8.8", "reconcile:inst-1"}) {
					t.Fatalf("res=%+v calls=%v", res, w.log)
				}
				return
			}
			if res.Published != 0 || !reflect.DeepEqual(w.log, suspendTriple("inst-1")) {
				t.Fatalf("res=%+v calls=%v", res, w.log)
			}
			_, _, attempts, nextAt, lease := w.row(t, "inst-1")
			if attempts != 1 || nextAt != w.now+2 || lease.Valid {
				t.Fatalf("finish(false): attempts=%d next=%d lease=%v", attempts, nextAt, lease)
			}
		})
	}
}

// Enroll/Reconcile errors and a malformed payload take the suspend path;
// a non-"published" reconcile state is a plain failure without suspend.
func TestG5ProcessFailures(t *testing.T) {
	cases := []struct {
		name  string
		reg   *g5Registry
		pay   string
		calls []string
	}{
		{"enroll_error", &g5Registry{enrollErr: errors.New("x")}, "", append([]string{"enroll:inst-1:8.8.8.8"}, suspendTriple("inst-1")...)},
		{"reconcile_error", &g5Registry{reconErr: errors.New("x")}, "", append([]string{"enroll:inst-1:8.8.8.8", "reconcile:inst-1"}, suspendTriple("inst-1")...)},
		{"reconcile_pending", &g5Registry{reconcile: "pending"}, "", []string{"enroll:inst-1:8.8.8.8", "reconcile:inst-1"}},
		{"payload_not_json", &g5Registry{}, `not-json`, suspendListing("inst-1")},
		{"enroll_panic", &g5Registry{enrollPanic: true}, "", append([]string{"enroll:inst-1:8.8.8.8"}, suspendListing("inst-1")...)},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w := newG5World(t)
			seedQueue(t, w.db, "inst-1", 1, 1, "d", "", w.now-10)
			if c.pay != "" {
				execAll(t, w.db, `UPDATE instance_network_queue SET payload='`+c.pay+`' WHERE instance_id='inst-1'`)
			}
			s := w.sched(t, c.reg, &g5Tunnel{usable: true}, nil)
			res, err := s.Tick(10)
			if err != nil || res.Processed != 1 || res.Published != 0 {
				t.Fatalf("tick = %+v %v", res, err)
			}
			if !reflect.DeepEqual(w.log, c.calls) {
				t.Fatalf("calls = %v want %v", w.log, c.calls)
			}
			pubSeq, pubDigest, attempts, _, lease := w.row(t, "inst-1")
			if pubSeq != 0 || pubDigest != "" || attempts != 1 || lease.Valid {
				t.Fatalf("row seq=%d digest=%q attempts=%d lease=%v", pubSeq, pubDigest, attempts, lease)
			}
		})
	}
}

// A panic in a job is contained and the SAME job is retried and published
// on a later tick after its backoff (one job, two Tick(1) calls). The
// same-tick continuation is TestG5PanicSameTickNextJob.
func TestG5PanicRetryAfterBackoff(t *testing.T) {
	w := newG5World(t)
	seedQueue(t, w.db, "inst-1", 1, 1, "d1", "", w.now-10)
	reg := &g5Registry{}
	s := w.sched(t, reg, &g5Tunnel{usable: true}, nil)
	reg.enrollPanic = true
	res, err := s.Tick(1)
	if err != nil || res.Processed != 1 || res.Published != 0 {
		t.Fatalf("panic tick = %+v %v", res, err)
	}
	reg.enrollPanic = false
	w.fa.now += 2 // past the 2s retry delay
	w.now = w.fa.now
	res, err = s.Tick(1)
	if err != nil || res.Published != 1 {
		t.Fatalf("retry tick = %+v %v", res, err)
	}
}

// Steady shortcut fallbacks: touch error, nil entry and an unusable tunnel
// all fall back to the full enroll/reconcile chain (source _steady).
func TestG5SteadyFallbacks(t *testing.T) {
	cases := []struct {
		name   string
		reg    *g5Registry
		usable bool
		pre    []string
	}{
		{"touch_error", &g5Registry{touchErr: errors.New("x")}, true, []string{"touch:inst-1"}},
		{"touch_nil", &g5Registry{touchNil: true}, true, []string{"touch:inst-1"}},
		{"tunnel_unusable", &g5Registry{}, false, []string{"touch:inst-1", "usable:inst-1:nvn.example.com"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w := newG5World(t)
			seedQueue(t, w.db, "inst-1", 1, 2, "same", "same", w.now-10)
			s := w.sched(t, c.reg, &g5Tunnel{usable: c.usable}, nil)
			res, err := s.Tick(10)
			if err != nil || res.Published != 1 {
				t.Fatalf("tick = %+v %v", res, err)
			}
			want := append(append([]string{}, c.pre...), "enroll:inst-1:8.8.8.8", "reconcile:inst-1")
			if !reflect.DeepEqual(w.log, want) {
				t.Fatalf("calls = %v want %v", w.log, want)
			}
		})
	}
}

// Observed divergence (reported, not repaired): a PANIC inside
// TouchPublication is caught by process() and takes the suspend path in
// Go, whereas the source _steady catches any exception and falls back to
// the full chain. This pins current Go behaviour for Root disposition.
func TestG5ObservedTouchPanicSuspends(t *testing.T) {
	w := newG5World(t)
	seedQueue(t, w.db, "inst-1", 1, 2, "same", "same", w.now-10)
	s := w.sched(t, &g5Registry{touchPanic: true}, &g5Tunnel{usable: true}, nil)
	res, err := s.Tick(10)
	if err != nil || res.Published != 0 {
		t.Fatalf("tick = %+v %v", res, err)
	}
	if !reflect.DeepEqual(w.log, append([]string{"touch:inst-1"}, suspendListing("inst-1")...)) {
		t.Fatalf("calls = %v", w.log)
	}
}

// Observed divergence: the source suspend path stops at the first raising
// call (single try/except: pass); Go ignores each error and still
// withdraws the publication and suspends the tunnel.
func TestG5ObservedSuspendContinuesAfterError(t *testing.T) {
	w := newG5World(t)
	seedQueue(t, w.db, "inst-1", 0, 1, "d", "", w.now-10)
	s := w.sched(t, &g5Registry{suspendErr: errors.New("x")}, &g5Tunnel{usable: true}, nil)
	if _, err := s.Tick(10); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(w.log, suspendTriple("inst-1")) {
		t.Fatalf("calls = %v", w.log)
	}
}

// Finish error (queue table gone during reconcile) propagates out of Tick
// with the job counted as processed and nothing published; in the source
// the finally-clause finish exception also propagates.
func TestG5FinishErrorPropagates(t *testing.T) {
	w := newG5World(t)
	seedQueue(t, w.db, "inst-1", 1, 1, "d", "", w.now-10)
	reg := &g5Registry{}
	reg.onReconcile = func() { execAll(t, w.db, `DROP TABLE instance_network_queue`) }
	s := w.sched(t, reg, &g5Tunnel{usable: true}, nil)
	res, err := s.Tick(10)
	if err == nil || res.Processed != 1 || res.Published != 0 {
		t.Fatalf("tick = %+v %v", res, err)
	}
}

// ClaimJobs error (queue table gone after renewals) propagates with zero
// processed jobs.
func TestG5ClaimErrorPropagates(t *testing.T) {
	w := newG5World(t)
	seedQueue(t, w.db, "inst-1", 1, 1, "d", "", w.now-10)
	ren := &g5Renewals{}
	ren.hook = func() { execAll(t, w.db, `DROP TABLE instance_network_queue`) }
	s := w.sched(t, &g5Registry{}, &g5Tunnel{usable: true}, ren)
	res, err := s.Tick(10)
	if err == nil || res != (TickResult{}) {
		t.Fatalf("tick = %+v %v", res, err)
	}
	if !reflect.DeepEqual(w.log, []string{"renewals.tick"}) {
		t.Fatalf("calls = %v", w.log)
	}
}

// Lease boundaries: a row whose lease_until is in the future is not
// claimed; lease_until == now is claimable. A Finish whose lease was
// replaced reports no commit and leaves the row untouched.
func TestG5LeaseBoundaries(t *testing.T) {
	w := newG5World(t)
	seedQueue(t, w.db, "inst-1", 1, 1, "d", "", w.now-10)
	execAll(t, w.db, `UPDATE instance_network_queue SET lease='other', lease_until=`+itoa(w.now+1)+` WHERE instance_id='inst-1'`)
	s := w.sched(t, &g5Registry{}, &g5Tunnel{usable: true}, nil)
	if res, err := s.Tick(10); err != nil || res.Processed != 0 || len(w.log) != 0 {
		t.Fatalf("leased row claimed: %+v %v %v", res, err, w.log)
	}
	execAll(t, w.db, `UPDATE instance_network_queue SET lease_until=`+itoa(w.now)+` WHERE instance_id='inst-1'`)
	jobs, err := w.reports.ClaimJobs(1)
	if err != nil || len(jobs) != 1 || jobs[0].LeaseUntil != w.now+30 || jobs[0].Attempts != 1 {
		t.Fatalf("claim at boundary: %v %v", jobs, err)
	}
	execAll(t, w.db, `UPDATE instance_network_queue SET lease='stolen' WHERE instance_id='inst-1'`)
	committed, err := w.reports.Finish(jobs[0], true)
	if err != nil || committed {
		t.Fatalf("stale-lease finish = %v %v", committed, err)
	}
	pubSeq, _, attempts, _, lease := w.row(t, "inst-1")
	// Reclaiming the expired previous lease already consumed one failed
	// attempt; the stale Finish must preserve that counter and new token.
	if pubSeq != 0 || attempts != 1 || lease.String != "stolen" {
		t.Fatalf("row changed: seq=%d attempts=%d lease=%v", pubSeq, attempts, lease)
	}
}

// Limit bounds beyond the existing 0/26 checks: the batch stops at limit
// even with more due jobs; 1 and 25 are accepted, negatives refused.
func TestG5LimitBatching(t *testing.T) {
	w := newG5World(t)
	for _, id := range []string{"inst-1", "inst-2", "inst-3"} {
		seedQueue(t, w.db, id, 1, 1, "d-"+id, "", w.now-10)
	}
	s := w.sched(t, &g5Registry{}, &g5Tunnel{usable: true}, nil)
	if _, err := s.Tick(-1); err == nil {
		t.Fatal("negative limit accepted")
	}
	res, err := s.Tick(2)
	if err != nil || res.Processed != 2 || res.Published != 2 {
		t.Fatalf("tick(2) = %+v %v", res, err)
	}
	res, err = s.Tick(25)
	if err != nil || res.Processed != 1 {
		t.Fatalf("tick(25) = %+v %v", res, err)
	}
}

// Constructor bounded-port validation (source: 0 < timeout <= 3, tunnel
// mode checks the verifier only, direct mode checks dns then verifier).
func TestG5BoundedPorts(t *testing.T) {
	w := newG5World(t)
	pub := &g5Publisher{log: &w.log}
	for _, to := range []float64{0, -1, 3.0000001, math.NaN(), math.Inf(1)} {
		if _, err := NewProviderScheduler(w.reports, &g5Registry{}, pub, nil, g5Port{to}, nil, nil, true); err == nil {
			t.Errorf("verifier timeout %v accepted", to)
		}
	}
	if _, err := NewProviderScheduler(w.reports, &g5Registry{}, pub, nil, g5Port{0.001}, nil, nil, true); err != nil {
		t.Errorf("tunnel mode, nil dns: %v", err)
	}
	if _, err := NewProviderScheduler(w.reports, &g5Registry{mode: "direct"}, pub, nil, g5Port{3}, nil, nil, true); err == nil {
		t.Error("direct mode without bounded dns accepted")
	}
	if _, err := NewProviderScheduler(w.reports, &g5Registry{mode: "direct"}, pub, g5Port{3}, g5Port{3}, nil, nil, true); err != nil {
		t.Errorf("direct mode bounded: %v", err)
	}
	if _, err := NewProviderScheduler(w.reports, &g5Registry{mode: "direct"}, pub, nil, nil, nil, nil, false); err != nil {
		t.Errorf("disabled scheduler validated ports: %v", err)
	}
}

// Run with an already-closed stop channel performs no tick (source:
// while not stop.is_set()).
func TestG5RunStoppedNoTick(t *testing.T) {
	w := newG5World(t)
	s := w.sched(t, &g5Registry{}, &g5Tunnel{usable: true}, &g5Renewals{})
	stop := make(chan struct{})
	close(stop)
	if res := s.Run(stop); res != (TickResult{}) || len(w.log) != 0 {
		t.Fatalf("run = %+v calls=%v", res, w.log)
	}
}

// G5.R1 (Root 14:50 UTC): two due jobs in ONE Tick; the first (inst-1,
// ordered first by next_at,instance_id) panics in Enroll, the second
// (inst-2) is still processed and published in the same tick.
func TestG5PanicSameTickNextJob(t *testing.T) {
	w := newG5World(t)
	seedQueue(t, w.db, "inst-1", 1, 1, "d1", "", w.now-10)
	seedQueue(t, w.db, "inst-2", 1, 1, "d2", "", w.now-10)
	s := w.sched(t, &g5Registry{panicFor: "inst-1"}, &g5Tunnel{usable: true}, nil)
	res, err := s.Tick(10)
	if err != nil || res.Processed != 2 || res.Published != 1 {
		t.Fatalf("tick = %+v %v", res, err)
	}
	want := append(append([]string{"enroll:inst-1:8.8.8.8"}, suspendListing("inst-1")...),
		"enroll:inst-2:8.8.8.8", "reconcile:inst-2")
	if !reflect.DeepEqual(w.log, want) {
		t.Fatalf("calls = %v want %v", w.log, want)
	}
	if pub, _, attempts, _, _ := w.row(t, "inst-1"); pub != 0 || attempts != 1 {
		t.Fatalf("inst-1 row pub=%d attempts=%d", pub, attempts)
	}
	if pub, dig, _, _, _ := w.row(t, "inst-2"); pub != 1 || dig != "d2" {
		t.Fatalf("inst-2 row pub=%d digest=%q", pub, dig)
	}
}

// G5.R1 D3 OBSERVED DIVERGENCE (pins current Go, not repaired): Run
// swallows a Tick error. The renewals hook closes stop and returns a
// sentinel error; Run discards the failed tick result and returns the
// zero result on the closed stop without waiting on the 10 s timer.
// Source run(): result=await asyncio.to_thread(self.tick) lets the
// renewals exception propagate out of run instead.
func TestG5ObservedRunSwallowsTickError(t *testing.T) {
	w := newG5World(t)
	seedQueue(t, w.db, "inst-1", 1, 1, "d", "", w.now-10)
	stop := make(chan struct{})
	ren := &g5Renewals{err: errors.New("renewals sentinel")}
	ren.hook = func() { close(stop) }
	s := w.sched(t, &g5Registry{}, &g5Tunnel{usable: true}, ren)
	done := make(chan TickResult, 1)
	go func() { done <- s.Run(stop) }()
	select {
	case res := <-done:
		if res != (TickResult{}) {
			t.Fatalf("run = %+v", res)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return on closed stop (would be waiting on the 10s timer)")
	}
	if !reflect.DeepEqual(w.log, []string{"renewals.tick"}) {
		t.Fatalf("calls = %v", w.log)
	}
	if _, _, attempts, _, lease := w.row(t, "inst-1"); attempts != 0 || lease.Valid {
		t.Fatalf("queue touched attempts=%d lease=%v", attempts, lease)
	}
}
