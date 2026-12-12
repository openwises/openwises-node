// agent.go ports agent.py's LicenseHeartbeatAgent: the verified
// heartbeat loop with failure backoff 60→120→240 plus jitter.
package agent

import (
	"context"
	"fmt"
	"math"
	"sync"

	"openwises/platform/internal/nodelicensing"
)

// AgentStatus mirrors agent.AgentStatus.
type AgentStatus struct {
	State    string
	Accepted int
	Failed   int
}

// HeartbeatRefresher is the HeartbeatClient surface the agent ticks
// (*licensing.HeartbeatClient implements it).
type HeartbeatRefresher interface {
	Refresh(ctx context.Context) licensing.RefreshResult
}

// HeartbeatTelemetry is the telemetry surface the agent records to.
type HeartbeatTelemetry interface {
	RecordHeartbeat(state string)
}

// OnVerifiedFunc notifies the agent's observer of an accepted lease.
// Errors and panics are swallowed by the agent, exactly as Python
// swallows observer exceptions so they cannot invalidate a persisted
// receipt.
type OnVerifiedFunc func(ctx context.Context, lease *licensing.Lease) error

// WaitFunc mirrors agent.wait_for_stop: true when the stop channel
// closes within the delay.
type WaitFunc func(stop <-chan struct{}, seconds float64) bool

// LicenseHeartbeatAgent ports LicenseHeartbeatAgent. Tick and Run are
// synchronous in Go; cancellation arrives via ctx (a cancelled ctx
// during Refresh propagates as an error, mirroring CancelledError).
type LicenseHeartbeatAgent struct {
	factory    func() (HeartbeatRefresher, error)
	enabled    bool
	interval   float64
	onVerified OnVerifiedFunc
	wait       WaitFunc
	rand       func() float64
	telemetry  HeartbeatTelemetry
	onAccepted func()

	mu       sync.Mutex
	client   HeartbeatRefresher
	running  bool
	accepted int
	failed   int
}

// NewLicenseHeartbeatAgent validates like the Python constructor:
// interval 30–3600 (NaN fails the comparison, as in Python) and a
// callable factory, wait and rand.
func NewLicenseHeartbeatAgent(factory func() (HeartbeatRefresher, error), enabled bool, intervalSeconds float64, onVerified OnVerifiedFunc, wait WaitFunc, randFunc func() float64, telemetry HeartbeatTelemetry) (*LicenseHeartbeatAgent, error) {
	if math.IsNaN(intervalSeconds) || intervalSeconds < 30 || intervalSeconds > 3600 {
		return nil, fmt.Errorf("heartbeat interval must be 30-3600 seconds")
	}
	if factory == nil || wait == nil || randFunc == nil {
		return nil, fmt.Errorf("explicit runtime factory and async wait required")
	}
	return &LicenseHeartbeatAgent{
		factory: factory, enabled: enabled, interval: intervalSeconds,
		onVerified: onVerified, wait: wait, rand: randFunc, telemetry: telemetry,
	}, nil
}

// SetOnAccepted installs a hook run after every accepted heartbeat
// (1.0.25: resets the persisted rotation-resolve backoff). Panics are
// swallowed like the other observers.
func (a *LicenseHeartbeatAgent) SetOnAccepted(fn func()) { a.onAccepted = fn }

// Tick ports LicenseHeartbeatAgent.tick. Factory and refresh errors
// propagate (the CLI maps them to instance_agent_unavailable); a
// cancelled ctx during refresh propagates as ctx.Err().
func (a *LicenseHeartbeatAgent) Tick(ctx context.Context) (AgentStatus, error) {
	if !a.enabled {
		return AgentStatus{State: "disabled"}, nil
	}
	a.mu.Lock()
	if a.client == nil {
		client, err := a.factory()
		if err != nil {
			a.mu.Unlock()
			return AgentStatus{}, err
		}
		if client == nil {
			a.mu.Unlock()
			return AgentStatus{}, fmt.Errorf("canonical verified heartbeat client required")
		}
		a.client = client
	}
	client := a.client
	a.mu.Unlock()
	result := client.Refresh(ctx)
	if err := ctx.Err(); err != nil {
		return AgentStatus{}, err
	}
	state := result.State
	switch state {
	case "accepted":
		a.mu.Lock()
		a.accepted++
		accepted, failed := a.accepted, a.failed
		a.mu.Unlock()
		if result.Lease != nil && a.onVerified != nil {
			func() {
				defer func() { _ = recover() }()
				_ = a.onVerified(ctx, result.Lease)
			}()
		}
		if a.onAccepted != nil {
			func() {
				defer func() { _ = recover() }()
				a.onAccepted()
			}()
		}
		a.recordTelemetry(state)
		return AgentStatus{State: state, Accepted: accepted, Failed: failed}, nil
	case "failed":
		a.mu.Lock()
		a.failed++
		accepted, failed := a.accepted, a.failed
		a.mu.Unlock()
		a.recordTelemetry(state)
		return AgentStatus{State: state, Accepted: accepted, Failed: failed}, nil
	default:
		a.mu.Lock()
		accepted, failed := a.accepted, a.failed
		a.mu.Unlock()
		a.recordTelemetry(state)
		return AgentStatus{State: state, Accepted: accepted, Failed: failed}, nil
	}
}

func (a *LicenseHeartbeatAgent) recordTelemetry(state string) {
	if a.telemetry == nil {
		return
	}
	func() {
		defer func() { _ = recover() }()
		a.telemetry.RecordHeartbeat(state)
	}()
}

// Run ports LicenseHeartbeatAgent.run. A zero-iteration run (stop
// already set) returns an empty status; that corner is unpinned in
// Python and documented here rather than guessed.
func (a *LicenseHeartbeatAgent) Run(ctx context.Context, stop <-chan struct{}) (AgentStatus, error) {
	if !a.enabled {
		return AgentStatus{State: "disabled"}, nil
	}
	a.mu.Lock()
	if a.running {
		a.mu.Unlock()
		return AgentStatus{State: "busy"}, nil
	}
	a.running = true
	a.mu.Unlock()
	defer func() {
		a.mu.Lock()
		a.running = false
		a.mu.Unlock()
	}()
	var last AgentStatus
	failures := 0
	for {
		if err := ctx.Err(); err != nil {
			return AgentStatus{}, err
		}
		select {
		case <-stop:
			return last, nil
		default:
		}
		status, err := a.Tick(ctx)
		if err != nil {
			return AgentStatus{}, err
		}
		last = status
		var delay float64
		if status.State == "accepted" {
			failures = 0
			delay = a.interval
		} else {
			delay = math.Min(240, 60*math.Pow(2, float64(failures))) * (0.9 + 0.2*a.rand())
			failures++
		}
		if a.wait(stop, delay) {
			break
		}
		if err := ctx.Err(); err != nil {
			return AgentStatus{}, err
		}
	}
	return last, nil
}

// Running reports whether Run is currently active (test seam).
func (a *LicenseHeartbeatAgent) Running() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.running
}
