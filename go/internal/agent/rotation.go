// rotation.go is the #26 F1 S3 RotationScheduler (contract R1.2, R2.2):
// a dedicated, bounded driver for an in-flight token rotation. It is
// independent of the heartbeat loop: it has its own timing taken only
// from the persisted rotation record (attempts at started_at+0/20/45,
// deadline started_at+90), and it never reads or changes the heartbeat
// failure streak or backoff. After an adopted 200 it calls OnAdopted so
// the new access is used at once (the confirming first use, R2.3 rule 1).
package agent

import (
	"context"
	"sync"

	"openwises/platform/internal/nodeconnectivity"
)

// RotationReconciler is contract port 2 (*connectivity.AgentTransport).
type RotationReconciler interface {
	ReconcileRotation(ctx context.Context) (connectivity.RotationOutcome, error)
}

// RotationIdleSeconds is the poll interval while no rotation is due.
const RotationIdleSeconds = 5.0

// RotationBusySeconds is the retry delay when the credential lock was
// held by another operation (no attempt was consumed).
const RotationBusySeconds = 1.0

// RotationScheduler drives ReconcileRotation.
type RotationScheduler struct {
	rotator   RotationReconciler
	wait      WaitFunc
	onAdopted func(ctx context.Context)
	clock     func() float64

	// selfRecover (#26 self-recovery, optional) runs when a step ends
	// in a run_recover state (failed or legacy rotating record).
	selfRecover SelfRecoverFunc

	// resolve (crash-safe rotation resolve, optional) runs first when a
	// step ends failed, legacy or not rotating (an interrupted exchange):
	// it settles an interrupted rotation without the owner.
	resolve RotationResolveFunc

	// selfHeal (1.0.25, optional) runs first in every step: it restores
	// credentials a 1.0.14-1.0.24 agent set aside on an ambiguous
	// device_revoked, once the centre resolves them (selfheal.go).
	selfHeal SelfHealFunc

	mu           sync.Mutex
	steps        int
	adopted      int
	outcomes     []string
	selfRecovery []string
	resolutions  []string
}

// RotationResolveFunc is one bounded resolve attempt
// (*connectivity.AgentTransport.ResolveRotation).
type RotationResolveFunc func(ctx context.Context) (connectivity.RotationResolveOutcome, error)

// SelfHealFunc is one bounded self-heal attempt
// (*connectivity.AgentTransport.SelfHealRemoved).
type SelfHealFunc func(ctx context.Context) (connectivity.SelfHealOutcome, error)

// SetSelfHeal installs the self-heal hook (nil: none).
func (s *RotationScheduler) SetSelfHeal(fn SelfHealFunc) { s.selfHeal = fn }

// SetRotationResolve installs the resolve hook (nil: none).
func (s *RotationScheduler) SetRotationResolve(fn RotationResolveFunc) { s.resolve = fn }

// ResolveOutcomes reports the resolve outcome history (not_eligible
// steps are not recorded).
func (s *RotationScheduler) ResolveOutcomes() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.resolutions...)
}

// SelfRecoverFunc is one bounded self-recovery attempt
// (*connectivity.AgentTransport.SelfRecover with the agent's mode and
// heartbeat watermark bound in).
type SelfRecoverFunc func(ctx context.Context) (connectivity.SelfRecoveryOutcome, error)

// SetSelfRecovery installs the self-recovery hook (nil: none).
func (s *RotationScheduler) SetSelfRecovery(fn SelfRecoverFunc) { s.selfRecover = fn }

// NewRotationScheduler builds a scheduler. wait may be nil for Step-only
// use (CLI tick); onAdopted may be nil.
func NewRotationScheduler(rotator RotationReconciler, wait WaitFunc, onAdopted func(ctx context.Context)) *RotationScheduler {
	s := &RotationScheduler{rotator: rotator, wait: wait, onAdopted: onAdopted}
	if t, ok := rotator.(*connectivity.AgentTransport); ok && t.Credentials != nil {
		s.clock = t.Credentials.Clock
	}
	return s
}

// SetClock sets the clock used to turn a persisted next_at into a delay
// (defaults to the transport's credential clock).
func (s *RotationScheduler) SetClock(clock func() float64) { s.clock = clock }

// Step runs one ReconcileRotation and, on an adoption, OnAdopted.
func (s *RotationScheduler) Step(ctx context.Context) (connectivity.RotationOutcome, error) {
	if s.selfHeal != nil {
		if sh, shErr := s.selfHeal(ctx); shErr == nil && sh.State == connectivity.SelfHealRestored {
			// Restored: the heartbeat confirms at once (onAdopted).
			return s.finish(ctx, connectivity.RotationOutcome{State: connectivity.RotationReady, Code: "self_healed"}, nil)
		}
	}
	out, err := s.rotator.ReconcileRotation(ctx)
	removed := err == nil && out.Code == connectivity.NodeRemovedCode
	licenceLocked := false
	if err == nil && !removed && s.resolve != nil && (out.State == connectivity.RotationFailed ||
		out.State == connectivity.RotationLegacy || out.State == connectivity.RotationNotRotating) {
		// An interrupted rotation (or exchange) is settled with the
		// center first: device key + persisted chain point, no owner.
		rr, rrErr := s.resolve(ctx)
		if rrErr != nil || rr.State != connectivity.ResolveNotEligible {
			s.mu.Lock()
			if rrErr != nil {
				s.resolutions = append(s.resolutions, "error")
			} else {
				s.resolutions = append(s.resolutions, rr.State)
			}
			s.mu.Unlock()
		}
		if rrErr == nil && rr.State == connectivity.ResolveResolved {
			out = connectivity.RotationOutcome{State: connectivity.RotationReady, Code: "rotation_resolved"}
		}
		if rr.Code == connectivity.NodeRemovedCode {
			// 1.0.14: removed at the centre; nothing more to try.
			removed = true
			out = connectivity.RotationOutcome{State: connectivity.RotationFailed, Code: connectivity.NodeRemovedCode}
		}
		if rrErr == nil && connectivity.IsInactiveCode(rr.Code) {
			// An inactive licence or device (1.0.25: device_revoked is
			// one too) is waited out with the same chain point (capped
			// backoff); self-recovery (a new key) is not tried.
			licenceLocked = true
		}
	}
	if err == nil && !removed && !licenceLocked && s.selfRecover != nil &&
		(out.State == connectivity.RotationFailed || out.State == connectivity.RotationLegacy) {
		// The rotation cannot progress by itself (local_status says
		// run_recover). Self-recovery is tried at most once per backoff
		// window; anything but recovered leaves the outcome as it was.
		sr, srErr := s.selfRecover(ctx)
		s.mu.Lock()
		if srErr != nil {
			s.selfRecovery = append(s.selfRecovery, "error")
		} else {
			s.selfRecovery = append(s.selfRecovery, sr.State)
		}
		s.mu.Unlock()
		if srErr == nil && sr.State == connectivity.SelfRecoveryRecovered {
			out = connectivity.RotationOutcome{State: connectivity.RotationReady, Code: "self_recovered"}
		}
	}
	return s.finish(ctx, out, err)
}

// finish records one step outcome and runs onAdopted on an adoption.
func (s *RotationScheduler) finish(ctx context.Context, out connectivity.RotationOutcome, err error) (connectivity.RotationOutcome, error) {
	s.mu.Lock()
	s.steps++
	if err == nil {
		s.outcomes = append(s.outcomes, out.State)
	}
	if err == nil && out.State == connectivity.RotationReady {
		s.adopted++
	}
	s.mu.Unlock()
	if err == nil && out.State == connectivity.RotationReady && s.onAdopted != nil {
		func() {
			defer func() { _ = recover() }()
			s.onAdopted(ctx)
		}()
	}
	return out, err
}

// Delay is the wait after an outcome: until the persisted next_at for a
// pending rotation, the busy retry, or the idle poll.
func (s *RotationScheduler) Delay(out connectivity.RotationOutcome) float64 {
	switch out.State {
	case connectivity.RotationNotDue, connectivity.RotationAmbiguous:
		if s.clock == nil {
			return RotationIdleSeconds
		}
		d := float64(out.NextAt) - s.clock()
		if d < 0 {
			d = 0
		}
		return d
	case connectivity.RotationBusy:
		return RotationBusySeconds
	}
	return RotationIdleSeconds
}

// Run loops Step/Delay until stop closes or ctx ends.
func (s *RotationScheduler) Run(ctx context.Context, stop <-chan struct{}) {
	for {
		if ctx.Err() != nil {
			return
		}
		select {
		case <-stop:
			return
		default:
		}
		out, err := s.Step(ctx)
		delay := RotationIdleSeconds
		if err == nil {
			delay = s.Delay(out)
		}
		if s.wait == nil || s.wait(stop, delay) {
			return
		}
	}
}

// SelfRecoveryOutcomes reports the self-recovery outcome history.
func (s *RotationScheduler) SelfRecoveryOutcomes() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.selfRecovery...)
}

// Stats reports steps, adoptions and the outcome history (test seam).
func (s *RotationScheduler) Stats() (steps, adopted int, outcomes []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.steps, s.adopted, append([]string(nil), s.outcomes...)
}
