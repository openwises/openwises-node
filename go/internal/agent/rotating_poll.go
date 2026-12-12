// rotating_poll.go is the #30 F5 RotatingPoller (contract §3.3 with the
// §8 R2 addendum): a bounded, opportunistic connector poll that runs only
// while a token rotation is in flight and the ORIGINAL access is still
// valid. It adds no grace and no authority: the idle check is an
// unlocked hint only, and FetchConnectorRotating / ConnectorDelivery.Apply
// re-decide everything under the credential lock. It never writes the
// credential record itself and never touches ReportNetwork, the F4
// reporter state, heartbeat counters or rotation counters.
package agent

import (
	"context"
	"errors"
	"sync"

	"openwises/platform/internal/nodeconnectivity"
)

// Poll budget (contract §3.3, Root Q2).
const (
	PollIdleSeconds     = 5.0
	PollIntervalSeconds = 3.0
	PollMaxAttempts     = 4
	PollYieldSeconds    = 7.0
)

// Poll outcome states (closed set, test seam).
const (
	PollIdle       = "idle"
	PollServed     = "served"
	PollExhausted  = "exhausted"
	PollYield      = "yield"
	PollApplied    = "applied"
	PollSuperseded = "superseded"
	PollFetchError = "fetch_error"
	PollApplyError = "apply_error"
	PollHintError  = "hint_error"
	PollStopped    = "stopped"
)

// RotatingFetcher is the poll-only Fetch entry (*connectivity.AgentTransport).
type RotatingFetcher interface {
	FetchConnectorRotating(ctx context.Context, expectedRotID string, yieldSeconds float64) (*connectivity.ConnectorBundle, error)
}

// ConnectorApplier is *connectivity.ConnectorDelivery.
type ConnectorApplier interface {
	Apply(*connectivity.ConnectorBundle) (string, error)
}

// HintReader is the UNLOCKED record read (*connectivity.AgentCredentials
// Read). It must never take the credential flock.
type HintReader interface {
	Read() (*connectivity.Record, error)
}

// PollOutcome is one Step's result. Category is the error category only
// (never the error text).
type PollOutcome struct {
	State    string
	RotID    string
	Attempt  int
	Category string
}

// RotatingPoller drives the bounded F5 burst per rot.id.
type RotatingPoller struct {
	hint  HintReader
	fetch RotatingFetcher
	apply ConnectorApplier
	wait  WaitFunc
	clock func() float64

	// goroutine-local burst bookkeeping, never persisted.
	lastRot string
	count   int
	done    bool

	// Fixed-size diagnostic ring (N1): at most PollOutcomeHistory most
	// recent outcomes, oldest overwritten; never grows with Run time.
	mu    sync.Mutex
	ring  [PollOutcomeHistory]PollOutcome
	next  int // ring slot written by the next Step
	steps int // retained count, saturates at PollOutcomeHistory
}

// PollOutcomeHistory is the fixed number of most recent Step outcomes
// kept in memory (test/diagnostic seam only; never persisted or logged).
const PollOutcomeHistory = 8

// NewRotatingPoller builds a poller. wait may be nil for Step-only use.
func NewRotatingPoller(hint HintReader, fetch RotatingFetcher, apply ConnectorApplier, wait WaitFunc, clock func() float64) *RotatingPoller {
	return &RotatingPoller{hint: hint, fetch: fetch, apply: apply, wait: wait, clock: clock}
}

func pollCategory(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, connectivity.ErrRotatingStale):
		return "stale"
	case errors.Is(err, connectivity.ErrRotatingYield):
		return "yield"
	case errors.Is(err, connectivity.ErrConnectorSuperseded):
		return "superseded"
	case connectivity.IsLockHeld(err):
		return "lock_held"
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return "canceled"
	}
	return "error"
}

// Step runs at most one Fetch+Apply pair.
func (p *RotatingPoller) Step(ctx context.Context) PollOutcome {
	out := p.step(ctx)
	p.mu.Lock()
	p.ring[p.next] = out
	p.next = (p.next + 1) % PollOutcomeHistory
	if p.steps < PollOutcomeHistory {
		p.steps++
	}
	p.mu.Unlock()
	return out
}

func (p *RotatingPoller) step(ctx context.Context) PollOutcome {
	if ctx.Err() != nil {
		return PollOutcome{State: PollStopped}
	}
	rec, err := p.hint.Read()
	if err != nil {
		return PollOutcome{State: PollHintError, Category: pollCategory(err)}
	}
	if phase, _ := rec.Str("phase"); phase != "rotating" {
		return PollOutcome{State: PollIdle}
	}
	rot, present, err := connectivity.RotationOf(rec)
	if err != nil || !present || rot.Failed != "" {
		return PollOutcome{State: PollIdle}
	}
	expiresAt, ok := rec.Int("access_expires_at")
	if !ok {
		return PollOutcome{State: PollIdle}
	}
	if rot.ID != p.lastRot {
		p.lastRot, p.count, p.done = rot.ID, 0, false
	}
	if p.done {
		return PollOutcome{State: PollServed, RotID: rot.ID, Attempt: p.count}
	}
	if p.count >= PollMaxAttempts {
		return PollOutcome{State: PollExhausted, RotID: rot.ID, Attempt: p.count}
	}
	limit := float64(expiresAt) / 1000
	if v := float64(rot.NextAt); v < limit {
		limit = v
	}
	if p.clock == nil || !(p.clock()+PollYieldSeconds < limit) {
		return PollOutcome{State: PollYield, RotID: rot.ID, Attempt: p.count}
	}
	p.count++
	attempt := p.count
	bundle, err := p.fetch.FetchConnectorRotating(ctx, rot.ID, PollYieldSeconds)
	if err != nil {
		return PollOutcome{State: PollFetchError, RotID: rot.ID, Attempt: attempt, Category: pollCategory(err)}
	}
	// N2: a cancellation known after the Fetch returned stops new work;
	// the bundle is discarded and no Apply is started. An Apply already
	// in progress is not interrupted (contract).
	if ctx.Err() != nil {
		return PollOutcome{State: PollStopped, RotID: rot.ID, Attempt: attempt, Category: "canceled"}
	}
	if _, err := p.apply.Apply(bundle); err != nil {
		if errors.Is(err, connectivity.ErrConnectorSuperseded) {
			p.done = true
			return PollOutcome{State: PollSuperseded, RotID: rot.ID, Attempt: attempt, Category: "superseded"}
		}
		return PollOutcome{State: PollApplyError, RotID: rot.ID, Attempt: attempt, Category: pollCategory(err)}
	}
	p.done = true
	return PollOutcome{State: PollApplied, RotID: rot.ID, Attempt: attempt}
}

// Delay is the wait after an outcome: the burst interval while attempts
// remain for the current rot.id, otherwise the idle hint period.
func (p *RotatingPoller) Delay(out PollOutcome) float64 {
	switch out.State {
	case PollFetchError, PollApplyError:
		if out.Attempt < PollMaxAttempts {
			return PollIntervalSeconds
		}
	}
	return PollIdleSeconds
}

// Run loops Step/Delay until stop closes or ctx ends. Cancelling ctx
// cancels an in-flight Request; an Apply already inside its locked block
// runs to completion before Run returns.
func (p *RotatingPoller) Run(ctx context.Context, stop <-chan struct{}) {
	for {
		if ctx.Err() != nil {
			return
		}
		select {
		case <-stop:
			return
		default:
		}
		out := p.Step(ctx)
		if p.wait == nil || p.wait(stop, p.Delay(out)) {
			return
		}
	}
}

// Outcomes returns the retained Step outcomes, oldest first: at most
// PollOutcomeHistory entries, the last element being the latest Step.
func (p *RotatingPoller) Outcomes() []PollOutcome {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]PollOutcome, 0, p.steps)
	for i := 0; i < p.steps; i++ {
		out = append(out, p.ring[(p.next-p.steps+i+PollOutcomeHistory)%PollOutcomeHistory])
	}
	return out
}

// Last returns the latest Step outcome; ok is false before any Step.
func (p *RotatingPoller) Last() (PollOutcome, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.steps == 0 {
		return PollOutcome{}, false
	}
	return p.ring[(p.next-1+PollOutcomeHistory)%PollOutcomeHistory], true
}
