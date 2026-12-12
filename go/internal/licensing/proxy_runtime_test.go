package licensing

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

type stubChecker struct{ decision Decision }

func (s stubChecker) CheckVerified(string, *ReceiptTrust, *Binding, int64, int64, int64, string) Decision {
	return s.decision
}

type fakeUsers struct {
	byPort map[int64][]string
	byID   map[string]*UserPlan
}

func (f fakeUsers) UserIDsByPort(port int64) ([]string, error) { return f.byPort[port], nil }
func (f fakeUsers) LookupUser(id string) (*UserPlan, error)    { return f.byID[id], nil }

func runtimeFixture(t *testing.T, checker VerifiedChecker, snap *AuthoritySnapshot, users UserStore) *ProxyLicenseRuntime {
	t.Helper()
	binding := &Binding{OwnerID: "owner-1", OrderID: "order-1", LicenseID: "license-1", InstanceID: "instance-1"}
	rt, err := NewProxyLicenseRuntime(checker, nil, binding,
		func() (*AuthoritySnapshot, error) { return snap, nil }, users,
		func() float64 { return float64(testNow) }, 0.02)
	if err != nil {
		t.Fatal(err)
	}
	return rt
}

func blockedReason(t *testing.T, err error) string {
	t.Helper()
	var lb *LicenseBlocked
	if !errors.As(err, &lb) {
		t.Fatalf("err = %v, want LicenseBlocked", err)
	}
	return lb.Reason
}

func TestProxyCheckPaths(t *testing.T) {
	expires := testNow + 3600
	ssh := true
	users := fakeUsers{byID: map[string]*UserPlan{
		"user-1":       {Status: "active", ExpiresAt: &expires, SSHAccess: false, PlanSSH: &ssh},
		"user-nossh":   {Status: "active", ExpiresAt: &expires},
		"suspended":    {Status: "suspended", ExpiresAt: &expires, SSHAccess: true},
		"expired":      {Status: "active", ExpiresAt: int64Ptr(testNow), SSHAccess: true},
		"null-expires": {Status: "active", ExpiresAt: nil, SSHAccess: true},
	}}
	snap := &AuthoritySnapshot{Binding: Binding{"owner-1", "order-1", "license-1", "instance-1"},
		Revision: 3, EntitlementEnd: testNow + 3600, Status: "active"}
	allowed := stubChecker{decision: Decision{Allowed: true, Reason: "licensed"}}

	rt := runtimeFixture(t, allowed, snap, users)
	if err := rt.Check("user-1", "ide.session"); err != nil {
		t.Fatalf("ide with plan ssh: %v", err)
	}
	if err := rt.Check("user-1", "ai.invoke"); err != nil {
		t.Fatalf("non-ide: %v", err)
	}
	if got := blockedReason(t, rt.Check("user-nossh", "ide.open")); got != "workspace_not_allowed" {
		t.Fatalf("ide without ssh: %s", got)
	}
	if err := rt.Check("user-nossh", "ai.invoke"); err != nil {
		t.Fatalf("non-ide without ssh: %v", err)
	}
	for user, want := range map[string]string{
		"ghost":        "user_plan_inactive",
		"suspended":    "user_plan_inactive",
		"expired":      "user_plan_inactive",
		"null-expires": "user_plan_inactive",
	} {
		if got := blockedReason(t, rt.Check(user, "ai.invoke")); got != want {
			t.Fatalf("%s: %s want %s", user, got, want)
		}
	}

	// A denied license decision surfaces its own reason.
	denying := stubChecker{decision: Deny("offline_timeout")}
	rt = runtimeFixture(t, denying, snap, users)
	if got := blockedReason(t, rt.Check("user-1", "ai.invoke")); got != "offline_timeout" {
		t.Fatalf("deny reason: %s", got)
	}

	// Binding drift between the runtime and the snapshot is a mismatch.
	drift := &AuthoritySnapshot{Binding: Binding{"owner-1", "order-1", "license-1", "instance-2"},
		Revision: 3, EntitlementEnd: testNow + 3600, Status: "active"}
	rt = runtimeFixture(t, allowed, drift, users)
	if got := blockedReason(t, rt.Check("user-1", "ai.invoke")); got != "binding_mismatch" {
		t.Fatalf("drift: %s", got)
	}

	// Loader failure is authorization_unavailable.
	binding := &Binding{OwnerID: "owner-1", OrderID: "order-1", LicenseID: "license-1", InstanceID: "instance-1"}
	rt2, err := NewProxyLicenseRuntime(allowed, nil, binding,
		func() (*AuthoritySnapshot, error) { return nil, errors.New("db down") }, users,
		func() float64 { return float64(testNow) }, 0.02)
	if err != nil {
		t.Fatal(err)
	}
	if got := blockedReason(t, rt2.Check("user-1", "ai.invoke")); got != "authorization_unavailable" {
		t.Fatalf("loader error: %s", got)
	}
}

func TestProxyIdeUser(t *testing.T) {
	expires := testNow + 3600
	users := fakeUsers{byPort: map[int64][]string{
		8001: {"user-1"},
		8002: {},
		8003: {"user-1", "user-2"},
	}, byID: map[string]*UserPlan{"user-1": {Status: "active", ExpiresAt: &expires}}}
	snap := &AuthoritySnapshot{Binding: Binding{"owner-1", "order-1", "license-1", "instance-1"},
		Revision: 3, EntitlementEnd: testNow + 3600, Status: "active"}
	rt := runtimeFixture(t, stubChecker{decision: Decision{Allowed: true, Reason: "licensed"}}, snap, users)
	if got, err := rt.IdeUser(8001); err != nil || got != "user-1" {
		t.Fatalf("one row: %q %v", got, err)
	}
	if got, err := rt.IdeUser(8002); err != nil || got != "" {
		t.Fatalf("zero rows: %q %v", got, err)
	}
	if got, err := rt.IdeUser(8003); err != nil || got != "" {
		t.Fatalf("two rows: %q %v", got, err)
	}
}

func TestProxyConstructorGuards(t *testing.T) {
	binding := &Binding{OwnerID: "o", OrderID: "ord", LicenseID: "l", InstanceID: "i"}
	for _, poll := range []float64{0, -1, 5.5} {
		if _, err := NewProxyLicenseRuntime(stubChecker{}, nil, binding, nil, nil, nil, poll); err == nil {
			t.Fatalf("poll %v accepted", poll)
		}
	}
	broken := &Binding{OwnerID: "", OrderID: "ord", LicenseID: "l", InstanceID: "i"}
	if _, err := NewProxyLicenseRuntime(stubChecker{}, nil, broken, nil, nil, nil, 1); err == nil {
		t.Fatal("broken binding accepted")
	}
}

type flipChecker struct {
	mu    sync.Mutex
	calls int
	allow int
}

func (f *flipChecker) CheckVerified(string, *ReceiptTrust, *Binding, int64, int64, int64, string) Decision {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.calls <= f.allow {
		return Decision{Allowed: true, Reason: "licensed"}
	}
	return Deny("license_suspended")
}

type closerValue struct{ closed *bool }

func (c closerValue) Close() error { *c.closed = true; return nil }

func TestProxyRunAcceptsAndBlocks(t *testing.T) {
	expires := testNow + 3600
	users := fakeUsers{byID: map[string]*UserPlan{
		"user-1": {Status: "active", ExpiresAt: &expires, SSHAccess: true},
	}}
	snap := &AuthoritySnapshot{Binding: Binding{"owner-1", "order-1", "license-1", "instance-1"},
		Revision: 3, EntitlementEnd: testNow + 3600, Status: "active"}

	// Happy path: operation completes, watcher and final check pass.
	rt := runtimeFixture(t, &flipChecker{allow: 1 << 30}, snap, users)
	got, err := rt.Run(context.Background(), func(ctx context.Context) (any, error) {
		return "result", nil
	}, "user-1", "ide.session")
	if err != nil || got != "result" {
		t.Fatalf("run happy: %v %v", got, err)
	}

	// Mid-flight revocation: the watcher notices, the operation is
	// cancelled, and its closable result is closed rather than orphaned.
	closed := false
	rt = runtimeFixture(t, &flipChecker{allow: 2}, snap, users)
	_, err = rt.Run(context.Background(), func(ctx context.Context) (any, error) {
		<-ctx.Done()
		return closerValue{closed: &closed}, nil
	}, "user-1", "ide.session")
	if got := blockedReason(t, err); got != "license_suspended" {
		t.Fatalf("run blocked reason: %s", got)
	}
	if !closed {
		t.Fatal("orphan result was not closed")
	}

	// Initial check failure prevents the operation from starting at all.
	started := false
	rt = runtimeFixture(t, &flipChecker{allow: 0}, snap, users)
	_, err = rt.Run(context.Background(), func(ctx context.Context) (any, error) {
		started = true
		return nil, nil
	}, "user-1", "ide.session")
	if err == nil || started {
		t.Fatalf("run pre-blocked: err %v started %v", err, started)
	}

	// Operation errors propagate.
	rt = runtimeFixture(t, &flipChecker{allow: 1 << 30}, snap, users)
	want := errors.New("upstream broke")
	if _, err := rt.Run(context.Background(), func(ctx context.Context) (any, error) {
		return nil, want
	}, "user-1", "ide.session"); !errors.Is(err, want) {
		t.Fatalf("run op error: %v", err)
	}

	// Watch returns the first failing check.
	rt = runtimeFixture(t, &flipChecker{allow: 1}, snap, users)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := rt.Watch(ctx, "user-1", "ide.session"); err == nil {
		t.Fatal("watch did not fail after revocation")
	} else if got := blockedReason(t, err); got != "license_suspended" {
		t.Fatalf("watch reason: %s", got)
	}
}
