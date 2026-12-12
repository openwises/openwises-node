package licensing

// Tests translated from platform/tests/test_trial_policy.py, plus direct
// unit tests for policy branches the golden fixtures exercise indirectly
// (panic/error callback handling in InterruptActive, deny-flag shape).

import (
	"errors"
	"testing"
)

// test_trial_policy.py::test_trial_is_fifteen_days
func TestTrialIsFifteenDays(t *testing.T) {
	if TrialDays != 15 {
		t.Fatalf("TRIAL_DAYS = %d, want 15", TrialDays)
	}
	start := int64(1_700_000_000)
	got, err := EffectiveEnd(&start, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if want := start + 15*Day; got != want {
		t.Fatalf("effective_end(first_activation=%d) = %d, want %d", start, got, want)
	}
}

// test_trial_policy.py::test_plan_and_manual_ends_still_win
func TestPlanAndManualEndsStillWin(t *testing.T) {
	start := int64(1_700_000_000)
	later := start + 40*Day
	if got, err := EffectiveEnd(&start, &later, nil); err != nil || got != later {
		t.Fatalf("plan end: got %d err %v, want %d", got, err, later)
	}
	if got, err := EffectiveEnd(&start, nil, &later); err != nil || got != later {
		t.Fatalf("manual end: got %d err %v, want %d", got, err, later)
	}
	if got, err := EffectiveEnd(nil, nil, nil); err != nil || got != 0 {
		t.Fatalf("empty: got %d err %v, want 0", got, err)
	}
}

func TestEffectiveEndRejectsNegative(t *testing.T) {
	neg := int64(-1)
	if _, err := EffectiveEnd(nil, &neg, nil); err == nil {
		t.Fatal("negative plan end accepted")
	}
	if _, err := EffectiveEnd(&neg, nil, nil); err == nil {
		t.Fatal("negative activation accepted")
	}
}

func TestActivationTimeRules(t *testing.T) {
	now := int64(2_000_000_000)
	if got, err := ActivationTime(nil, now); err != nil || got != now {
		t.Fatalf("first activation: got %d err %v", got, err)
	}
	existing := int64(111)
	if got, err := ActivationTime(&existing, now); err != nil || got != 111 {
		t.Fatalf("existing kept: got %d err %v", got, err)
	}
	if _, err := ActivationTime(nil, -5); err == nil {
		t.Fatal("negative now accepted")
	}
	negExisting := int64(-1)
	if _, err := ActivationTime(&negExisting, now); err == nil {
		t.Fatal("negative existing accepted")
	}
}

// The unknown-action denial must NOT carry deny()'s interrupt flags, while
// a real denial must. This distinction is load-bearing for callers.
func TestDecisionFlagShapes(t *testing.T) {
	b := &Binding{OwnerID: "o", OrderID: "ord", LicenseID: "lic", InstanceID: "inst"}
	unknown := Decide("shell.exec", b, nil, 100, 0, 200, "active", nil)
	if unknown.Allowed || unknown.Reason != "unknown_action" || unknown.InterruptInference || unknown.CloseIDE {
		t.Fatalf("unknown action decision = %+v", unknown)
	}
	denied := Decide("ai.invoke", b, nil, 100, 0, 200, "active", nil)
	if denied.Allowed || !denied.InterruptInference || !denied.CloseIDE {
		t.Fatalf("deny decision = %+v", denied)
	}
	remote := RemoteAction("anything")
	if remote.Allowed || remote.Reason != "remote_actions_not_approved" || remote.InterruptInference || remote.CloseIDE {
		t.Fatalf("remote action decision = %+v", remote)
	}
}

func TestInterruptActive(t *testing.T) {
	denyAll := Deny("x")
	yes := func() (bool, error) { return true, nil }
	no := func() (bool, error) { return false, nil }
	boom := func() (bool, error) { return false, errors.New("nope") }
	panics := func() (bool, error) { panic("kaboom") }

	out := InterruptActive(denyAll, yes, yes)
	if out["inference"] != "stopped" || out["ide"] != "stopped" || len(out) != 2 {
		t.Fatalf("both ack: %v", out)
	}
	out = InterruptActive(denyAll, no, yes)
	if out["inference"] != "failed" || out["ide"] != "stopped" {
		t.Fatalf("one unacked: %v", out)
	}
	out = InterruptActive(denyAll, boom, yes)
	if out["inference"] != "failed" || out["ide"] != "stopped" {
		t.Fatalf("one error: %v", out)
	}
	// A panicking callback is a failure and must not skip the other closure.
	out = InterruptActive(denyAll, panics, yes)
	if out["inference"] != "failed" || out["ide"] != "stopped" {
		t.Fatalf("one panic: %v", out)
	}
	// Nothing required -> no outcomes, callbacks untouched.
	called := false
	spy := func() (bool, error) { called = true; return true, nil }
	out = InterruptActive(Decision{Allowed: true, Reason: "licensed"}, spy, spy)
	if len(out) != 0 || called {
		t.Fatalf("unrequired: %v called=%v", out, called)
	}
}

func TestRequireOwnerDirect(t *testing.T) {
	b := Binding{OwnerID: "owner-1", OrderID: "o", LicenseID: "l", InstanceID: "i"}
	if err := b.RequireOwner("owner-1"); err != nil {
		t.Fatal(err)
	}
	if err := b.RequireOwner("owner-2"); !errors.Is(err, ErrPermission) {
		t.Fatalf("wrong owner: %v", err)
	}
	if err := b.RequireOwner(123); !errors.Is(err, ErrPermission) {
		t.Fatalf("non-string owner: %v", err)
	}
	incomplete := Binding{OwnerID: "owner-1", OrderID: "", LicenseID: "l", InstanceID: "i"}
	if err := incomplete.RequireOwner("owner-1"); err == nil || errors.Is(err, ErrPermission) {
		t.Fatalf("incomplete binding: %v", err)
	}
}
