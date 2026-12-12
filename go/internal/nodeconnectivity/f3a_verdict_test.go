package connectivity

// #28 F3-a (design b926d257 R2.2/R3.1): positional Verdict at the
// enumerated Enroll/Reconcile return sites, the cleanupAfterDeny
// conversion in the inner authority branch only, and byte-identical
// legacy wrappers. Synthetic temp SQLite and fake ports only.

import (
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"

	"openwises/platform/internal/nodeidentity"
	"openwises/platform/internal/nodelicensing"
)

const f3vMarker = "F3V-SENSITIVE-MARKER-9d02"

type f3vBomb struct{ touched *atomic.Int64 }

func (b *f3vBomb) hit() string                { b.touched.Add(1); panic(f3vMarker) }
func (b *f3vBomb) Error() string              { return b.hit() }
func (b *f3vBomb) String() string             { return b.hit() }
func (b *f3vBomb) GoString() string           { return b.hit() }
func (b *f3vBomb) Format(f fmt.State, c rune) { b.hit() }

type f3vAuthority struct {
	snaps []*AuthoritySnapshot
	calls int
	errAt int
}

func (a *f3vAuthority) Snapshot(string) (*AuthoritySnapshot, error) {
	a.calls++
	if a.errAt != 0 && a.calls == a.errAt {
		return nil, errors.New("snapshot store unavailable")
	}
	i := a.calls - 1
	if i >= len(a.snaps) {
		i = len(a.snaps) - 1
	}
	s := *a.snaps[i]
	b := *s.Binding
	s.Binding = &b
	return &s, nil
}

func f3vSnap() *AuthoritySnapshot {
	return &AuthoritySnapshot{Status: "active", EntitlementEnd: 1700010000, Revision: 1,
		Binding: &licensing.Binding{OwnerID: "owner-1", OrderID: "order-1", LicenseID: "lic-1", InstanceID: "inst-1"}}
}

type f3vPub struct {
	withdraw    int
	withdrawErr error
	panicVal    any
}

func (p *f3vPub) Publish(instanceID, hostname, operation string, checked int64) error { return nil }
func (p *f3vPub) Withdraw(instanceID, operation string) error {
	p.withdraw++
	if p.panicVal != nil {
		panic(p.panicVal)
	}
	return p.withdrawErr
}

type f3vTunnel struct {
	err      error
	panicVal any
}

func (f *f3vTunnel) Ensure(row map[string]any, operation string) (map[string]any, error) {
	if f.panicVal != nil {
		panic(f.panicVal)
	}
	return nil, f.err
}

type f3vRig struct {
	reg     *Registry
	auth    *f3vAuthority
	clock   int64
	pub     *f3vPub
	tun     *f3vTunnel
	lines   []string
	touched atomic.Int64
}

func newF3vRig(t *testing.T, enabled bool, route string) *f3vRig {
	t.Helper()
	rig := &f3vRig{auth: &f3vAuthority{snaps: []*AuthoritySnapshot{f3vSnap()}}, clock: 1700000000,
		pub: &f3vPub{}, tun: &f3vTunnel{}}
	reg, err := NewRegistry(filepath.Join(t.TempDir(), "reg.db"), "example.invalid", rig.auth,
		func() int64 { return rig.clock }, enabled, route, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { reg.Close() })
	if err := reg.Initialize(); err != nil {
		t.Fatal(err)
	}
	reg.SetLogger(func(format string, args ...any) { rig.lines = append(rig.lines, fmt.Sprintf(format, args...)) })
	rig.reg = reg
	return rig
}

func (rig *f3vRig) bomb() *f3vBomb { return &f3vBomb{touched: &rig.touched} }

func (rig *f3vRig) enroll(t *testing.T, local []string, consent bool) {
	t.Helper()
	if _, err := rig.reg.Enroll("inst-1", "owner-1", local, nil, nil, consent); err != nil {
		t.Fatalf("setup enroll: %v", err)
	}
	rig.auth.calls = 0
	rig.lines = nil
}

func (rig *f3vRig) ports() ReconcilePorts {
	return ReconcilePorts{Publisher: rig.pub, Tunnel: rig.tun, Verifier: nil, DNS: nil}
}

func f3vErrStr(err error) string {
	if err == nil {
		return "<nil>"
	}
	return err.Error()
}

func TestF3aEnrollVerdictSites(t *testing.T) {
	cases := []struct {
		name    string
		enabled bool
		pre     bool // run a successful enroll first
		arm     func(rig *f3vRig)
		want    Verdict
		wantErr bool
	}{
		{"disabled", false, false, nil, VerdictDeny, true},
		{"live_inactive", true, false, func(r *f3vRig) { r.auth.snaps[0].Status = "inactive" }, VerdictDeny, true},
		{"live_expired", true, false, func(r *f3vRig) { r.auth.snaps[0].EntitlementEnd = r.clock }, VerdictDeny, true},
		{"live_owner_mismatch", true, false, func(r *f3vRig) { r.auth.snaps[0].Binding.OwnerID = "owner-2" }, VerdictDeny, true},
		{"live_snapshot_error_unclassified", true, false, func(r *f3vRig) { r.auth.errAt = 1 }, VerdictUnclassified, true},
		{"reassignment_order", true, true, func(r *f3vRig) { r.auth.snaps[0].Binding.OrderID = "order-2" }, VerdictDeny, true},
		{"rollback_clock", true, true, func(r *f3vRig) { r.clock-- }, VerdictDeny, true},
		{"rollback_revision", true, true, func(r *f3vRig) {
			r.auth.snaps = []*AuthoritySnapshot{f3vSnap()}
			r.auth.snaps[0].Revision = 0
		}, VerdictDeny, true},
		{"success_first", true, false, nil, VerdictUnclassified, false},
		{"success_update", true, true, nil, VerdictUnclassified, false},
	}
	for _, c := range cases {
		c := c
		t.Run(c.name, func(t *testing.T) {
			rig := newF3vRig(t, c.enabled, "tunnel")
			if c.pre {
				rig.enroll(t, []string{"8.8.8.8"}, true)
				// Revision 0 needs the stored row at revision 1 first.
			}
			if c.arm != nil {
				c.arm(rig)
			}
			_, v, err := rig.reg.EnrollClassified("inst-1", "owner-1", []string{"8.8.8.8"}, nil, nil, true)
			if v != c.want || (err != nil) != c.wantErr {
				t.Fatalf("EnrollClassified verdict=%d err=%v, want verdict=%d err=%v", v, err, c.want, c.wantErr)
			}
		})
	}
}

func TestF3aReconcileVerdictSites(t *testing.T) {
	marked := func(code string) error { return MarkTunnelAuthorityRefusal(identity.NewPairingError(code, 403)) }
	cases := []struct {
		name      string
		enabled   bool
		route     string
		local     []string
		consent   bool
		enroll    bool
		arm       func(rig *f3vRig)
		wantState string
		want      Verdict
		wantErr   error // nil = no error; errAny = any non-nil
	}{
		{"disabled", false, "tunnel", nil, true, false, nil, "", VerdictDeny, errAny},
		{"live_inactive", true, "tunnel", []string{"8.8.8.8"}, true, true, func(r *f3vRig) { r.auth.snaps[0].Status = "inactive" }, "", VerdictDeny, errAny},
		{"live_snapshot_error_unclassified", true, "tunnel", []string{"8.8.8.8"}, true, true, func(r *f3vRig) { r.auth.errAt = 1 }, "", VerdictUnclassified, errAny},
		{"missing_row", true, "tunnel", nil, true, false, nil, "", VerdictDeny, errAny},
		{"stale_revision", true, "tunnel", []string{"8.8.8.8"}, true, true, func(r *f3vRig) { r.auth.snaps[0].Revision = 2 }, "", VerdictDeny, errAny},
		{"stale_clock", true, "tunnel", []string{"8.8.8.8"}, true, true, func(r *f3vRig) { r.clock-- }, "", VerdictDeny, errAny},
		{"binding_mismatch", true, "tunnel", []string{"8.8.8.8"}, true, true, func(r *f3vRig) { r.auth.snaps[0].Binding.LicenseID = "lic-2" }, "", VerdictDeny, errAny},
		{"consent0_unpublished", true, "tunnel", []string{"8.8.8.8"}, false, true, nil, "unpublished", VerdictDeny, nil},
		{"consent0_withdraw_error", true, "tunnel", []string{"8.8.8.8"}, false, true, func(r *f3vRig) { r.pub.withdrawErr = errors.New("w") }, "", VerdictDeny, errAny},
		{"bad_route_consent1_unclassified", true, "direct", []string{"10.0.0.1"}, true, true, nil, "unpublished", VerdictUnclassified, nil},
		{"inner_marked_device_revoked_retry_nil", true, "tunnel", []string{"8.8.8.8"}, true, true, func(r *f3vRig) { r.tun.err = marked("device_revoked") }, "retry", VerdictDeny, nil},
		{"inner_marked_consent_retry_nil", true, "tunnel", []string{"8.8.8.8"}, true, true, func(r *f3vRig) { r.tun.err = marked("network_consent_required") }, "retry", VerdictDeny, nil},
		{"inner_marked_binding_retry_nil", true, "tunnel", []string{"8.8.8.8"}, true, true, func(r *f3vRig) { r.tun.err = marked("binding_changed") }, "retry", VerdictDeny, nil},
		{"inner_cleanup_error", true, "tunnel", []string{"8.8.8.8"}, true, true, func(r *f3vRig) {
			r.tun.err = marked("device_revoked")
			r.pub.withdrawErr = errors.New("w")
		}, "", VerdictDeny, errAny},
		{"inner_cleanup_panic", true, "tunnel", []string{"8.8.8.8"}, true, true, func(r *f3vRig) {
			r.tun.err = marked("device_revoked")
			r.pub.panicVal = r.bomb()
		}, "", VerdictDeny, errCleanupPanicAfterDeny},
		{"transient_plain_error", true, "tunnel", []string{"8.8.8.8"}, true, true, func(r *f3vRig) { r.tun.err = errors.New("device_revoked") }, "retry", VerdictNonAuthority, nil},
		{"transient_unmarked_pairing", true, "tunnel", []string{"8.8.8.8"}, true, true, func(r *f3vRig) { r.tun.err = identity.NewPairingError("device_revoked", 403) }, "retry", VerdictNonAuthority, nil},
		{"transient_wrapped_marker", true, "tunnel", []string{"8.8.8.8"}, true, true, func(r *f3vRig) { r.tun.err = fmt.Errorf("x: %w", marked("device_revoked")) }, "retry", VerdictNonAuthority, nil},
		{"transient_sentinel_text", true, "tunnel", []string{"8.8.8.8"}, true, true, func(r *f3vRig) { r.tun.err = errors.New("registry permission denied: Binding mismatch") }, "retry", VerdictNonAuthority, nil},
	}
	for _, c := range cases {
		c := c
		t.Run(c.name, func(t *testing.T) {
			rig := newF3vRig(t, c.enabled, c.route)
			if c.enroll {
				rig.enroll(t, c.local, c.consent)
			}
			if c.arm != nil {
				c.arm(rig)
			}
			state, v, err := rig.reg.ReconcileClassified("inst-1", "owner-1", rig.ports())
			if state != c.wantState || v != c.want {
				t.Fatalf("ReconcileClassified = %q verdict=%d err=%v, want %q verdict=%d", state, v, err, c.wantState, c.want)
			}
			switch {
			case c.wantErr == nil && err != nil:
				t.Fatalf("err = %v, want nil", err)
			case c.wantErr == errAny && err == nil:
				t.Fatalf("err = nil, want non-nil")
			case c.wantErr != nil && c.wantErr != errAny && err != c.wantErr:
				t.Fatalf("err = %v, want exactly %v", err, c.wantErr)
			}
			if n := rig.touched.Load(); n != 0 {
				t.Errorf("panic value formatted %d times", n)
			}
			for _, l := range rig.lines {
				if strings.Contains(l, f3vMarker) {
					t.Errorf("log carries the panic marker: %q", l)
				}
			}
		})
	}
}

var errAny = errors.New("any non-nil error")

// R3.1 scope: a panic elsewhere in Reconcile (not in the post-Deny
// cleanup) is not converted; it propagates unchanged.
func TestF3aPanicOutsideCleanupPropagates(t *testing.T) {
	rig := newF3vRig(t, true, "tunnel")
	rig.enroll(t, []string{"8.8.8.8"}, true)
	rig.tun.panicVal = "tunnel ensure boom"
	defer func() {
		if r := recover(); r != "tunnel ensure boom" {
			t.Fatalf("recovered %v, want the original panic to propagate", r)
		}
	}()
	rig.reg.ReconcileClassified("inst-1", "owner-1", rig.ports())
	t.Fatal("ReconcileClassified returned instead of panicking")
}

// cleanupAfterDeny: error passthrough, nil passthrough, panic -> fixed
// sentinel with the panic value never touched.
func TestF3aCleanupAfterDenyHelper(t *testing.T) {
	var touched atomic.Int64
	e := errors.New("e")
	if err := cleanupAfterDeny(func() error { return nil }); err != nil {
		t.Fatalf("nil -> %v", err)
	}
	if err := cleanupAfterDeny(func() error { return e }); err != e {
		t.Fatalf("err -> %v", err)
	}
	if err := cleanupAfterDeny(func() error { panic(&f3vBomb{touched: &touched}) }); err != errCleanupPanicAfterDeny {
		t.Fatalf("panic -> %v", err)
	}
	if touched.Load() != 0 {
		t.Fatalf("panic value formatted")
	}
	if errCleanupPanicAfterDeny.Error() != "registry cleanup failed after deny" || strings.Contains(errCleanupPanicAfterDeny.Error(), "%") {
		t.Fatalf("sentinel text not constant: %q", errCleanupPanicAfterDeny.Error())
	}
}

// Legacy wrappers stay byte-identical to the Classified result minus the
// Verdict, including the registry log lines, for every scenario that does
// not mutate state between the two calls.
func TestF3aWrappersByteIdentical(t *testing.T) {
	marked := MarkTunnelAuthorityRefusal(identity.NewPairingError("device_revoked", 403))
	scen := []struct {
		name    string
		consent bool
		arm     func(r *f3vRig)
	}{
		{"live_inactive", true, func(r *f3vRig) { r.auth.snaps[0].Status = "inactive" }},
		{"stale", true, func(r *f3vRig) { r.auth.snaps[0].Revision = 2 }},
		{"consent0", false, nil},
		{"inner_deny", true, func(r *f3vRig) { r.tun.err = marked }},
		{"inner_deny_cleanup_err", true, func(r *f3vRig) { r.tun.err = marked; r.pub.withdrawErr = errors.New("w") }},
		{"transient", true, func(r *f3vRig) { r.tun.err = errors.New("t") }},
	}
	for _, s := range scen {
		s := s
		t.Run(s.name, func(t *testing.T) {
			rig := newF3vRig(t, true, "tunnel")
			rig.enroll(t, []string{"8.8.8.8"}, s.consent)
			if s.arm != nil {
				s.arm(rig)
			}
			st1, _, err1 := rig.reg.ReconcileClassified("inst-1", "owner-1", rig.ports())
			l1 := rig.lines
			rig.lines, rig.auth.calls = nil, 0
			st2, err2 := rig.reg.Reconcile("inst-1", "owner-1", rig.ports())
			l2 := rig.lines
			if st1 != st2 || f3vErrStr(err1) != f3vErrStr(err2) || !reflect.DeepEqual(l1, l2) {
				t.Fatalf("wrapper differs: (%q,%s,%q) vs (%q,%s,%q)", st1, f3vErrStr(err1), l1, st2, f3vErrStr(err2), l2)
			}

			rig.lines, rig.auth.calls = nil, 0
			m1, _, e1 := rig.reg.EnrollClassified("inst-1", "owner-1", []string{"8.8.8.8"}, nil, nil, s.consent)
			rig.lines, rig.auth.calls = nil, 0
			m2, e2 := rig.reg.Enroll("inst-1", "owner-1", []string{"8.8.8.8"}, nil, nil, s.consent)
			if !reflect.DeepEqual(m1, m2) || f3vErrStr(e1) != f3vErrStr(e2) {
				t.Fatalf("enroll wrapper differs: %v %s vs %v %s", m1, f3vErrStr(e1), m2, f3vErrStr(e2))
			}
		})
	}
}
