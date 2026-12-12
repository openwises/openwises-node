package agent

// #30 F5 RotatingPoller (contract §3.3, §8.2, §8.4 item 4'). Fake hint /
// fetch / apply plus synthetic temp credentials and a blocking fake
// RoundTripper; no real HTTP, instance, key or provider.

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"openwises/platform/internal/nodeconnectivity"
	"openwises/platform/internal/nodelicensing"
)

const (
	pT0    = int64(2000000000)
	pRotA  = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	pRotB  = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
	pAcc   = "wi_at_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	pZone  = "example.invalid"
	pSite  = "6d7b5f68-69d2-4d27-bb39-2d105a2143ca"
	pOwner = "00000000000000000000000000000001"
)

// pRotating is an in-memory rotating hint record: rot started at t0,
// next_at t0+20, original access expiry expSec.
func pRotating(id string, expSec int64, failed string) *connectivity.Record {
	r := connectivity.NewRecord()
	r.Set("phase", "rotating")
	r.Set("access_expires_at", expSec*1000)
	r.Set("rot", rotRecord(id, pT0, 1, 1, pT0+20, failed))
	return r
}

type fakeHint struct {
	mu  sync.Mutex
	rec *connectivity.Record
	n   int
}

func (h *fakeHint) Read() (*connectivity.Record, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.n++
	return h.rec, nil
}

func (h *fakeHint) set(r *connectivity.Record) { h.mu.Lock(); h.rec = r; h.mu.Unlock() }

type fakeFetch struct {
	calls []string
	yield []float64
	err   func(n int) error
}

func (f *fakeFetch) FetchConnectorRotating(_ context.Context, id string, y float64) (*connectivity.ConnectorBundle, error) {
	f.calls = append(f.calls, id)
	f.yield = append(f.yield, y)
	if f.err != nil {
		if err := f.err(len(f.calls)); err != nil {
			return nil, err
		}
	}
	return &connectivity.ConnectorBundle{InstanceID: "instance-A"}, nil
}

type fakeApply struct {
	n   int
	err func(n int) error
}

func (a *fakeApply) Apply(*connectivity.ConnectorBundle) (string, error) {
	a.n++
	if a.err != nil {
		if err := a.err(a.n); err != nil {
			return "", err
		}
	}
	return "running", nil
}

var errFake = errors.New("fake fetch failure")

func pClock(v *float64) func() float64 { return func() float64 { return *v } }

func TestF5PollerCapPerRotID(t *testing.T) {
	now := float64(pT0 + 1)
	hint := &fakeHint{rec: pRotating(pRotA, pT0+60, "")}
	f := &fakeFetch{err: func(int) error { return errFake }}
	a := &fakeApply{}
	p := NewRotatingPoller(hint, f, a, nil, pClock(&now))
	var states []string
	var delays []float64
	for i := 0; i < 6; i++ {
		out := p.Step(context.Background())
		states = append(states, out.State)
		delays = append(delays, p.Delay(out))
	}
	if len(f.calls) != PollMaxAttempts || a.n != 0 {
		t.Fatalf("fetches = %d applies = %d, want %d/0", len(f.calls), a.n, PollMaxAttempts)
	}
	want := []string{PollFetchError, PollFetchError, PollFetchError, PollFetchError, PollExhausted, PollExhausted}
	wantD := []float64{3, 3, 3, 5, 5, 5}
	for i := range want {
		if states[i] != want[i] || delays[i] != wantD[i] {
			t.Fatalf("states %v delays %v", states, delays)
		}
	}
	for _, y := range f.yield {
		if y != PollYieldSeconds {
			t.Fatalf("yield passed = %v", f.yield)
		}
	}
	// A new rot.id opens exactly one new bounded burst.
	hint.set(pRotating(pRotB, pT0+60, ""))
	for i := 0; i < 6; i++ {
		p.Step(context.Background())
	}
	if len(f.calls) != 2*PollMaxAttempts || f.calls[PollMaxAttempts] != pRotB {
		t.Fatalf("calls after R2 = %v", f.calls)
	}
}

func TestF5PollerStopsOnFirstSuccess(t *testing.T) {
	now := float64(pT0 + 1)
	hint := &fakeHint{rec: pRotating(pRotA, pT0+60, "")}
	f := &fakeFetch{err: func(n int) error {
		if n == 1 {
			return errFake
		}
		return nil
	}}
	a := &fakeApply{}
	p := NewRotatingPoller(hint, f, a, nil, pClock(&now))
	var states []string
	for i := 0; i < 5; i++ {
		states = append(states, p.Step(context.Background()).State)
	}
	if len(f.calls) != 2 || a.n != 1 {
		t.Fatalf("fetches %d applies %d states %v", len(f.calls), a.n, states)
	}
	if states[1] != PollApplied || states[2] != PollServed || states[4] != PollServed {
		t.Fatalf("states %v", states)
	}
}

func TestF5PollerSupersededEndsBurst(t *testing.T) {
	now := float64(pT0 + 1)
	hint := &fakeHint{rec: pRotating(pRotA, pT0+60, "")}
	f := &fakeFetch{}
	a := &fakeApply{err: func(int) error { return connectivity.ErrConnectorSuperseded }}
	p := NewRotatingPoller(hint, f, a, nil, pClock(&now))
	if out := p.Step(context.Background()); out.State != PollSuperseded {
		t.Fatalf("out %+v", out)
	}
	p.Step(context.Background())
	if len(f.calls) != 1 {
		t.Fatalf("fetches after superseded = %d", len(f.calls))
	}
}

func TestF5PollerYieldRule(t *testing.T) {
	cases := []struct {
		name  string
		exp   int64
		now   float64
		fetch int
	}{
		{"expiry_min_boundary", pT0 + 14, float64(pT0 + 7), 0},
		{"expiry_min_inside", pT0 + 14, float64(pT0) + 6.999, 1},
		{"next_at_min_boundary", pT0 + 60, float64(pT0 + 13), 0},
		{"next_at_min_inside", pT0 + 60, float64(pT0) + 12.5, 1},
		{"expired", pT0 + 14, float64(pT0 + 20), 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			now := tc.now
			f := &fakeFetch{}
			p := NewRotatingPoller(&fakeHint{rec: pRotating(pRotA, tc.exp, "")}, f, &fakeApply{}, nil, pClock(&now))
			out := p.Step(context.Background())
			if len(f.calls) != tc.fetch {
				t.Fatalf("fetches = %d (%s), want %d", len(f.calls), out.State, tc.fetch)
			}
			if tc.fetch == 0 && (out.State != PollYield || p.Delay(out) != PollIdleSeconds) {
				t.Fatalf("out = %+v", out)
			}
		})
	}
}

func TestF5PollerIdleHints(t *testing.T) {
	now := float64(pT0 + 1)
	ready := connectivity.NewRecord()
	ready.Set("phase", "ready")
	ready.Set("access_expires_at", (pT0+300)*1000)
	legacy := connectivity.NewRecord()
	legacy.Set("phase", "rotating")
	legacy.Set("access_expires_at", (pT0+60)*1000)
	for name, rec := range map[string]*connectivity.Record{
		"ready": ready, "legacy": legacy, "failed": pRotating(pRotA, pT0+60, "invalid_grant"),
	} {
		f := &fakeFetch{}
		p := NewRotatingPoller(&fakeHint{rec: rec}, f, &fakeApply{}, nil, pClock(&now))
		if out := p.Step(context.Background()); out.State != PollIdle || len(f.calls) != 0 || p.Delay(out) != PollIdleSeconds {
			t.Fatalf("%s: out %+v fetches %d", name, out, len(f.calls))
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	f := &fakeFetch{}
	p := NewRotatingPoller(&fakeHint{rec: pRotating(pRotA, pT0+60, "")}, f, &fakeApply{}, nil, pClock(&now))
	if out := p.Step(ctx); out.State != PollStopped || len(f.calls) != 0 {
		t.Fatalf("cancelled step = %+v", out)
	}
}

// --- real temp credentials (synthetic) ---

func pCreds(t *testing.T, now *atomic.Int64) *connectivity.AgentCredentials {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	b := &licensing.Binding{OwnerID: pOwner, OrderID: "order-A", LicenseID: "license-A", InstanceID: "instance-A"}
	creds, err := connectivity.NewAgentCredentials(filepath.Join(dir, "credentials.json"),
		"https://license.example.invalid", pSite, b, func() float64 { return float64(now.Load()) })
	if err != nil {
		t.Fatal(err)
	}
	if _, err := creds.Initialize(); err != nil {
		t.Fatal(err)
	}
	return creds
}

func pSetRecord(t *testing.T, creds *connectivity.AgentCredentials, phase string, rot *connectivity.Record) {
	t.Helper()
	err := creds.Locked(func() error {
		rec, err := creds.Read()
		if err != nil {
			return err
		}
		rec.Set("phase", phase)
		rec.Set("access", pAcc)
		rec.Set("refresh", "wi_rt_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
		rec.Set("access_expires_at", (pT0+14)*1000)
		if rot != nil {
			rec.Set("rot", rot)
		} else {
			rec.Pop("rot")
		}
		return creds.Write(rec)
	})
	if err != nil {
		t.Fatal(err)
	}
}

// The idle path never takes the credential flock: with the lock held by
// another holder (a heartbeat Send), an idle Step still reads its hint
// and reports idle; concurrently, a lock holder never sees lock-held
// caused by idle Steps.
func TestF5PollerIdleTakesNoLock(t *testing.T) {
	var now atomic.Int64
	now.Store(pT0 + 1)
	creds := pCreds(t, &now)
	pSetRecord(t, creds, "ready", nil)
	f := &fakeFetch{}
	p := NewRotatingPoller(creds, f, &fakeApply{}, nil, func() float64 { return float64(now.Load()) })
	var out PollOutcome
	if err := creds.Locked(func() error { out = p.Step(context.Background()); return nil }); err != nil {
		t.Fatal(err)
	}
	if out.State != PollIdle || len(f.calls) != 0 {
		t.Fatalf("idle step under a held lock = %+v", out)
	}
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			default:
				p.Step(context.Background())
			}
		}
	}()
	held := 0
	for i := 0; i < 300; i++ {
		if err := creds.Locked(func() error { return nil }); err != nil {
			if connectivity.IsLockHeld(err) {
				held++
			} else {
				t.Error(err)
			}
		}
	}
	close(stop)
	<-done
	if held != 0 {
		t.Fatalf("lock holder saw lock-held %d times from idle Steps", held)
	}
}

// Stop: cancelling the derived ctx cancels the in-flight Request of the
// real poll Fetch entry, Run returns and joins within a bounded time.
func TestF5PollerStopCancelsInFlightRequest(t *testing.T) {
	var now atomic.Int64
	now.Store(pT0 + 2)
	creds := pCreds(t, &now)
	pSetRecord(t, creds, "rotating", rotRecord(pRotA, pT0, 1, 1, pT0+20, ""))
	inFlight := make(chan struct{})
	var once sync.Once
	var requests atomic.Int32
	rt := roundTrip(func(r *http.Request) (*http.Response, error) {
		requests.Add(1)
		once.Do(func() { close(inFlight) })
		<-r.Context().Done()
		return nil, r.Context().Err()
	})
	tr, err := connectivity.NewAgentTransport(creds, connectivity.TransportConfig{
		Enabled: true, ConnectorZone: pZone, RoundTripper: WireRecRT(t, rt)})
	if err != nil {
		t.Fatal(err)
	}
	a := &fakeApply{}
	stop := make(chan struct{})
	wait := func(s <-chan struct{}, _ float64) bool { <-s; return true }
	p := NewRotatingPoller(creds, tr, a, wait, func() float64 { return float64(now.Load()) })
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); p.Run(ctx, stop) }()
	select {
	case <-inFlight:
	case <-time.After(5 * time.Second):
		t.Fatal("no in-flight request")
	}
	start := time.Now()
	close(stop)
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not join after stop + cancel")
	}
	if time.Since(start) > 2*time.Second || a.n != 0 || requests.Load() != 1 {
		t.Fatalf("join %v applies %d requests %d", time.Since(start), a.n, requests.Load())
	}
	outs := p.Outcomes()
	if len(outs) != 1 || outs[0].State != PollFetchError || outs[0].Category != "canceled" {
		t.Fatalf("outcomes %+v", outs)
	}
	// The flock was released: a heartbeat-side holder gets it at once.
	if err := creds.Locked(func() error { return nil }); err != nil {
		t.Fatalf("lock after stop: %v", err)
	}
}

type blockingApply struct {
	entered chan struct{}
	release chan struct{}
	done    atomic.Bool
}

func (b *blockingApply) Apply(*connectivity.ConnectorBundle) (string, error) {
	close(b.entered)
	<-b.release
	b.done.Store(true)
	return "running", nil
}

// Stop waits for an Apply already in flight before Run returns.
func TestF5PollerStopWaitsForInFlightApply(t *testing.T) {
	now := float64(pT0 + 1)
	a := &blockingApply{entered: make(chan struct{}), release: make(chan struct{})}
	stop := make(chan struct{})
	wait := func(s <-chan struct{}, _ float64) bool { <-s; return true }
	p := NewRotatingPoller(&fakeHint{rec: pRotating(pRotA, pT0+60, "")}, &fakeFetch{}, a, wait, pClock(&now))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); p.Run(ctx, stop) }()
	select {
	case <-a.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("apply not entered")
	}
	close(stop)
	cancel()
	select {
	case <-done:
		t.Fatal("Run returned while Apply was in flight")
	case <-time.After(100 * time.Millisecond):
	}
	close(a.release)
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not join after Apply completed")
	}
	if !a.done.Load() {
		t.Fatal("apply did not complete")
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// N1 (Root codex-f5-go-r3-two-poller-fixes-20261107): the outcome
// history is a fixed ring of PollOutcomeHistory entries; a long idle Run
// never grows it, and the latest outcome is always available.
func TestF5PollerOutcomeHistoryFixedCap(t *testing.T) {
	r := connectivity.NewRecord()
	r.Set("phase", "ready")
	p := NewRotatingPoller(&fakeHint{rec: r}, &fakeFetch{}, &fakeApply{}, nil, func() float64 { return float64(pT0) })
	if _, ok := p.Last(); ok || len(p.Outcomes()) != 0 {
		t.Fatal("history not empty before any Step")
	}
	if len(p.ring) != PollOutcomeHistory || PollOutcomeHistory != 8 {
		t.Fatalf("ring size %d const %d, want fixed 8", len(p.ring), PollOutcomeHistory)
	}
	for i := 1; i <= 512; i++ {
		if out := p.Step(context.Background()); out.State != PollIdle {
			t.Fatalf("step %d state %s, want idle", i, out.State)
		}
		want := i
		if want > PollOutcomeHistory {
			want = PollOutcomeHistory
		}
		if n := len(p.Outcomes()); n != want {
			t.Fatalf("step %d retained %d, want %d", i, n, want)
		}
		if last, ok := p.Last(); !ok || last.State != PollIdle {
			t.Fatalf("step %d last %+v ok %v", i, last, ok)
		}
	}
	// Order and latest: distinct rot.ids per Step, failing Fetch.
	hint := &fakeHint{}
	now := float64(pT0 + 1)
	q := NewRotatingPoller(hint, &fakeFetch{err: func(int) error { return errFake }}, &fakeApply{}, nil, pClock(&now))
	ids := make([]string, 0, 20)
	for i := 0; i < 20; i++ {
		id := strings.Repeat(string(rune('A'+i)), 43)
		ids = append(ids, id)
		hint.set(pRotating(id, pT0+60, ""))
		if out := q.Step(context.Background()); out.State != PollFetchError || out.RotID != id {
			t.Fatalf("step %d out %+v", i, out)
		}
		last, ok := q.Last()
		if !ok || last.RotID != id || last.State != PollFetchError || last.Attempt != 1 {
			t.Fatalf("step %d last %+v", i, last)
		}
	}
	outs := q.Outcomes()
	if len(outs) != PollOutcomeHistory {
		t.Fatalf("retained %d", len(outs))
	}
	for i, o := range outs {
		if o.RotID != ids[len(ids)-PollOutcomeHistory+i] {
			t.Fatalf("outcome %d rot %s, want oldest-first last %d", i, o.RotID, PollOutcomeHistory)
		}
	}
}

// cancelAfterFetch returns a successful bundle after cancelling ctx.
type cancelAfterFetch struct {
	cancel context.CancelFunc
	n      int
}

func (f *cancelAfterFetch) FetchConnectorRotating(context.Context, string, float64) (*connectivity.ConnectorBundle, error) {
	f.n++
	f.cancel()
	return &connectivity.ConnectorBundle{InstanceID: "instance-A"}, nil
}

// N2: a successful Fetch followed by a known cancellation starts no Apply.
func TestF5PollerCanceledAfterFetchNoApply(t *testing.T) {
	now := float64(pT0 + 1)
	hint := &fakeHint{rec: pRotating(pRotA, pT0+60, "")}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	f := &cancelAfterFetch{cancel: cancel}
	a := &fakeApply{}
	p := NewRotatingPoller(hint, f, a, nil, pClock(&now))
	out := p.Step(ctx)
	if f.n != 1 || a.n != 0 || out.State != PollStopped || out.Category != "canceled" || out.RotID != pRotA || out.Attempt != 1 {
		t.Fatalf("out %+v fetches %d applies %d", out, f.n, a.n)
	}
	if out := p.Step(ctx); out.State != PollStopped || f.n != 1 || a.n != 0 {
		t.Fatalf("second step %+v fetches %d applies %d", out, f.n, a.n)
	}
}
