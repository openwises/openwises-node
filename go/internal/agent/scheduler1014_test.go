package agent

import (
	"context"
	"testing"

	"openwises/platform/internal/nodeconnectivity"
	"openwises/platform/internal/nodelicensing"
)

// 1.0.14: after a removal nothing more is tried; under a licence lock
// self-recovery (a new key) is never tried.
func TestSchedulerRemovedAndLicenceLock(t *testing.T) {
	cases := []struct {
		name     string
		out      connectivity.RotationOutcome
		resolve  connectivity.RotationResolveOutcome
		resolves int
		recovers int
	}{
		{"removed_by_rotation", connectivity.RotationOutcome{State: connectivity.RotationFailed, Code: connectivity.NodeRemovedCode},
			connectivity.RotationResolveOutcome{State: connectivity.ResolveNotEligible}, 0, 0},
		{"removed_by_resolve", connectivity.RotationOutcome{State: connectivity.RotationLegacy},
			connectivity.RotationResolveOutcome{State: connectivity.ResolveHalted, Code: connectivity.NodeRemovedCode}, 1, 0},
		{"licence_lock", connectivity.RotationOutcome{State: connectivity.RotationLegacy},
			connectivity.RotationResolveOutcome{State: connectivity.ResolveRetry, Code: connectivity.LicenseInactiveCode}, 1, 0},
		{"device_revoked_lock", connectivity.RotationOutcome{State: connectivity.RotationLegacy},
			connectivity.RotationResolveOutcome{State: connectivity.ResolveRetry, Code: connectivity.DeviceRevokedCode}, 1, 0},
		{"device_expired_lock", connectivity.RotationOutcome{State: connectivity.RotationLegacy},
			connectivity.RotationResolveOutcome{State: connectivity.ResolveRetry, Code: connectivity.DeviceExpiredCode}, 1, 0},
		{"other_retry", connectivity.RotationOutcome{State: connectivity.RotationLegacy},
			connectivity.RotationResolveOutcome{State: connectivity.ResolveRetry, Code: "transport"}, 1, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := NewRotationScheduler(&fakeRotator{outs: []connectivity.RotationOutcome{tc.out}}, nil, nil)
			resolves, recovers := 0, 0
			s.SetRotationResolve(func(context.Context) (connectivity.RotationResolveOutcome, error) {
				resolves++
				return tc.resolve, nil
			})
			s.SetSelfRecovery(func(context.Context) (connectivity.SelfRecoveryOutcome, error) {
				recovers++
				return connectivity.SelfRecoveryOutcome{State: connectivity.SelfRecoveryRetry}, nil
			})
			out, err := s.Step(context.Background())
			if err != nil || resolves != tc.resolves || recovers != tc.recovers {
				t.Fatalf("out %+v err %v resolves %d recovers %d", out, err, resolves, recovers)
			}
			if tc.resolve.Code == connectivity.NodeRemovedCode && out.Code != connectivity.NodeRemovedCode {
				t.Fatalf("out %+v", out)
			}
		})
	}
}

// 1.0.25: the self-heal runs first; a restore is an adoption (the
// heartbeat is woken) and skips the rotation step; anything else falls
// through to the ordinary step.
func TestSchedulerSelfHeal(t *testing.T) {
	for _, tc := range []struct {
		state   string
		ready   bool
		rotates int
	}{
		{connectivity.SelfHealRestored, true, 0},
		{connectivity.SelfHealNotApplicable, false, 1},
		{connectivity.SelfHealRetry, false, 1},
		{connectivity.SelfHealRefused, false, 1},
	} {
		rot := &fakeRotator{outs: []connectivity.RotationOutcome{{State: connectivity.RotationNotRotating}}}
		woken := 0
		s := NewRotationScheduler(rot, nil, func(context.Context) { woken++ })
		s.SetSelfHeal(func(context.Context) (connectivity.SelfHealOutcome, error) {
			return connectivity.SelfHealOutcome{State: tc.state}, nil
		})
		out, err := s.Step(context.Background())
		if err != nil || (out.State == connectivity.RotationReady) != tc.ready || (woken == 1) != tc.ready {
			t.Fatalf("%s: out %+v err %v woken %d", tc.state, out, err, woken)
		}
		if tc.ready && out.Code != "self_healed" {
			t.Fatalf("code %q", out.Code)
		}
	}
}

// 1.0.25: an accepted heartbeat runs the reset hook; a failed one not.
func TestHeartbeatOnAccepted(t *testing.T) {
	for _, state := range []string{"accepted", "failed"} {
		calls := 0
		a, err := NewLicenseHeartbeatAgent(func() (HeartbeatRefresher, error) { return stateRefresher(state), nil },
			true, 60, nil, func(<-chan struct{}, float64) bool { return true }, func() float64 { return 0.5 }, nil)
		if err != nil {
			t.Fatal(err)
		}
		a.SetOnAccepted(func() { calls++; panic("swallowed") })
		if _, err := a.Tick(context.Background()); err != nil {
			t.Fatal(err)
		}
		if (calls == 1) != (state == "accepted") {
			t.Fatalf("%s: calls %d", state, calls)
		}
	}
}

type stateRefresher string

func (s stateRefresher) Refresh(context.Context) licensing.RefreshResult {
	return licensing.RefreshResult{State: string(s)}
}
