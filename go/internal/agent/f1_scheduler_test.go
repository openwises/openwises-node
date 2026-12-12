package agent

// #26 F1 S3 RotationScheduler (contract R1.2 rule 1, R2.2, R2.3 rule 1)
// and the rotation status mapping. Fake reconciler / fake clock only.

import (
	"context"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"openwises/platform/internal/nodeconnectivity"
	"openwises/platform/internal/nodelicensing"
)

type fakeReconciler struct {
	clock *float64
	outs  []connectivity.RotationOutcome
	calls []float64
}

func (f *fakeReconciler) ReconcileRotation(context.Context) (connectivity.RotationOutcome, error) {
	f.calls = append(f.calls, *f.clock)
	if len(f.outs) == 0 {
		return connectivity.RotationOutcome{State: connectivity.RotationNotRotating}, nil
	}
	out := f.outs[0]
	f.outs = f.outs[1:]
	return out, nil
}

// The scheduler's delays come only from the persisted next_at; adoption
// triggers the immediate confirming heartbeat before any further wait.
func TestF1S3SchedulerTimingAndAdoption(t *testing.T) {
	now := 1000.0
	f := &fakeReconciler{clock: &now, outs: []connectivity.RotationOutcome{
		{State: connectivity.RotationNotDue, NextAt: 1020},
		{State: connectivity.RotationAmbiguous, NextAt: 1045},
		{State: connectivity.RotationBusy},
		{State: connectivity.RotationReady},
	}}
	var events []string
	var waits []float64
	stop := make(chan struct{})
	wait := func(_ <-chan struct{}, d float64) bool {
		waits = append(waits, d)
		events = append(events, "wait")
		now += d
		return len(waits) >= 5
	}
	s := NewRotationScheduler(f, wait, func(context.Context) { events = append(events, "heartbeat") })
	s.SetClock(func() float64 { return now })
	s.Run(context.Background(), stop)
	want := []float64{20, 25, RotationBusySeconds, RotationIdleSeconds, RotationIdleSeconds}
	if len(waits) != len(want) {
		t.Fatalf("waits %v", waits)
	}
	for i := range want {
		if math.Abs(waits[i]-want[i]) > 1e-9 {
			t.Fatalf("waits %v, want %v", waits, want)
		}
	}
	if strings.Join(events, ",") != "wait,wait,wait,heartbeat,wait,wait" {
		t.Fatalf("events %v", events)
	}
	if _, adopted, _ := s.Stats(); adopted != 1 {
		t.Fatalf("adopted %d", adopted)
	}
}

type failingRefresher struct{ n int }

func (f *failingRefresher) Refresh(context.Context) licensing.RefreshResult {
	f.n++
	return licensing.RefreshResult{State: "failed"}
}

// A heartbeat failure streak (Run backoff 54..264s) has no influence on
// rotation timing: the scheduler shares no state with the heartbeat
// loop, and a rotation outcome never changes the heartbeat counters.
func TestF1S3SchedulerIndependentOfHeartbeatBackoff(t *testing.T) {
	ref := &failingRefresher{}
	var hbWaits []float64
	hbStop := make(chan struct{})
	hb, err := NewLicenseHeartbeatAgent(func() (HeartbeatRefresher, error) { return ref, nil }, true, 240, nil,
		func(_ <-chan struct{}, d float64) bool { hbWaits = append(hbWaits, d); return len(hbWaits) >= 4 },
		func() float64 { return 0.5 }, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := hb.Run(context.Background(), hbStop); err != nil {
		t.Fatal(err)
	}
	if hbWaits[3] != 240 || hbWaits[1] != 120 {
		t.Fatalf("heartbeat backoff fixture %v", hbWaits)
	}
	now := 5000.0
	f := &fakeReconciler{clock: &now, outs: []connectivity.RotationOutcome{
		{State: connectivity.RotationAmbiguous, NextAt: 5020},
		{State: connectivity.RotationAmbiguous, NextAt: 5045},
		{State: connectivity.RotationAmbiguous, NextAt: 5090},
		{State: connectivity.RotationFailed, Code: connectivity.RotationFailWindowClosed},
	}}
	var waits []float64
	s := NewRotationScheduler(f, func(_ <-chan struct{}, d float64) bool {
		waits = append(waits, d)
		now += d
		return len(waits) >= 4
	}, nil)
	s.SetClock(func() float64 { return now })
	s.Run(context.Background(), make(chan struct{}))
	want := []float64{20, 25, 45, RotationIdleSeconds}
	for i := range want {
		if waits[i] != want[i] {
			t.Fatalf("rotation waits %v, want %v (heartbeat backoff must not leak)", waits, want)
		}
	}
	if len(f.calls) != 4 || f.calls[1] != 5020 || f.calls[2] != 5045 || f.calls[3] != 5090 {
		t.Fatalf("attempt times %v", f.calls)
	}
	accepted, failed := hb.accepted, hb.failed
	if accepted != 0 || failed != 4 {
		t.Fatalf("heartbeat counters changed: %d/%d", accepted, failed)
	}
}

func rotRecord(id string, started, mint, wire, next int64, failed string) *connectivity.Record {
	r := connectivity.NewRecord()
	r.Set("id", id)
	r.Set("started_at", started)
	r.Set("deadline", started+90)
	r.Set("mint_attempts", mint)
	r.Set("wire_posts", wire)
	r.Set("next_at", next)
	if failed != "" {
		r.Set("failed", failed)
	}
	return r
}

// Status mapping: rot drives lock/next; legacy keeps amb_count.
func TestF1S3StatusMapping(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	now := 2000000050.0
	binding := &licensing.Binding{OwnerID: "00000000000000000000000000000001",
		OrderID: "order-A", LicenseID: "license-A", InstanceID: "instance-A"}
	creds, err := connectivity.NewAgentCredentials(filepath.Join(root, "credentials.json"),
		"https://license.example.invalid", "6d7b5f68-69d2-4d27-bb39-2d105a2143ca",
		binding, func() float64 { return now })
	if err != nil {
		t.Fatal(err)
	}
	if _, err := creds.Initialize(); err != nil {
		t.Fatal(err)
	}
	id := strings.Repeat("A", 43)
	cases := []struct {
		name       string
		rot        *connectivity.Record
		amb        int64
		lock, next string
	}{
		{"open", rotRecord(id, 2000000000, 2, 2, 2000000045, ""), -1, "token_rotation_ambiguous", "retry_window_open"},
		{"mint_spent", rotRecord(id, 2000000000, 3, 3, 2000000090, ""), -1, "token_rotation_ambiguous", "run_recover"},
		{"past_deadline", rotRecord(id, 1999999900, 1, 1, 1999999920, ""), -1, "token_rotation_ambiguous", "run_recover"},
		{"failed", rotRecord(id, 2000000000, 1, 1, 2000000020, "invalid_grant"), -1, "token_rotation_failed", "run_recover"},
		{"legacy_no_rot", nil, -1, "token_rotation_ambiguous", "run_recover"},
		{"legacy_amb1", nil, 1, "token_rotation_ambiguous", "retry_window_open"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := creds.Locked(func() error {
				rec, err := creds.Read()
				if err != nil {
					return err
				}
				rec.Set("phase", "rotating")
				rec.Pop("rot")
				rec.Pop("amb_count")
				if tc.rot != nil {
					rec.Set("rot", tc.rot)
				}
				if tc.amb >= 0 {
					rec.Set("amb_count", tc.amb)
				}
				return creds.Write(rec)
			}); err != nil {
				t.Fatal(err)
			}
			st, err := ComputeLocalStatus(creds, root)
			if err != nil {
				t.Fatal(err)
			}
			if strVal(st.LockReason) != tc.lock || strVal(st.NextAction) != tc.next || st.Connected {
				t.Fatalf("%s/%s, want %s/%s", strVal(st.LockReason), strVal(st.NextAction), tc.lock, tc.next)
			}
		})
	}
}
