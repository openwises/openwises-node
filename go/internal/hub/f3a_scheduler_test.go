package hub

// #28 F3-a (design b926d257 R2/R3/R4): trusted L/R classification at the
// scheduler boundary. Real connectivity.Registry, real TunnelBroker and
// real NetworkReports over a synthetic private SQLite; only the
// provider (counting Ensure/Disable), the authority snapshot source,
// the publisher and the verifier are fakes. This file uses only
// identifiers present on the unmodified base so it compiles there and
// reports the missing behaviour as assertion failures.

import (
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"openwises/platform/internal/connectivity"
	"openwises/platform/internal/identity"
	"openwises/platform/internal/licensing"
)

const f3Marker = "F3A-SENSITIVE-MARKER-41c9"

// f3Bomb panics (and counts) whenever anything tries to format it.
type f3Bomb struct{ touched *atomic.Int64 }

func (b *f3Bomb) hit() string                { b.touched.Add(1); panic(f3Marker) }
func (b *f3Bomb) Error() string              { return b.hit() }
func (b *f3Bomb) String() string             { return b.hit() }
func (b *f3Bomb) GoString() string           { return b.hit() }
func (b *f3Bomb) Format(f fmt.State, c rune) { b.hit() }

type f3Authority struct {
	snaps    []*connectivity.AuthoritySnapshot
	calls    int
	errAt    int // 1-based call index returning an error, 0 = never
	panicAt  int // 1-based call index panicking, 0 = never
	panicVal any
}

func (a *f3Authority) Snapshot(instanceID string) (*connectivity.AuthoritySnapshot, error) {
	a.calls++
	if a.panicAt != 0 && a.calls == a.panicAt {
		panic(a.panicVal)
	}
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

type f3Pub struct {
	cw02Publisher
	withdrawCurrent int
	withdrawPanic   any
}

func (p *f3Pub) Withdraw(instanceID, operation string) error {
	p.withdraw++
	if p.withdrawPanic != nil {
		panic(p.withdrawPanic)
	}
	return p.withdrawErr
}
func (p *f3Pub) WithdrawCurrent(instanceID, owner string) error {
	p.withdrawCurrent++
	return nil
}

type f3Ver struct{ cw02Verifier }

func (v *f3Ver) TimeoutSeconds() float64 { return 3 }

type f3PanicNow struct {
	*fakeAccounts
	nowCalls atomic.Int64
}

func (f *f3PanicNow) Now() int64 { f.nowCalls.Add(1); panic("now boom") }

type f3Capture struct {
	mu    sync.Mutex
	lines []string
	bad   int
}

func (c *f3Capture) logf(format string, args ...any) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, a := range args {
		if reflect.TypeOf(a) != reflect.TypeOf("") {
			c.bad++
			return
		}
	}
	c.lines = append(c.lines, fmt.Sprintf(format, args...))
}

type f3World struct {
	db       *sql.DB
	fa       *fakeAccounts
	store    *identity.Store
	svc      *fakeService
	reports  *NetworkReports
	broker   *TunnelBroker
	provider *cw02Provider
	auth     *f3Authority
	reg      *connectivity.Registry
	regPath  string
	pub      *f3Pub
	ver      *f3Ver
	clock    int64
	touched  atomic.Int64
}

func f3Snap() *connectivity.AuthoritySnapshot {
	return &connectivity.AuthoritySnapshot{
		Status: "active", EntitlementEnd: cw02Now + 10000, Revision: 1,
		Binding: &licensing.Binding{OwnerID: "owner-1", OrderID: "order-1", LicenseID: "lic-1", InstanceID: "inst-1"},
	}
}

// newF3World builds the world and drives one real successful
// reconcile through the real broker, so the onboarding row is
// published and the delivery row exists with usable=1. Counters are
// zeroed afterwards.
func newF3World(t *testing.T) *f3World {
	t.Helper()
	db, dsn := openTestDBPath(t)
	fa := &fakeAccounts{db: db, now: cw02Now}
	store := newTestStore(t, dsn, cw02Now)
	if err := store.Initialize(); err != nil {
		t.Fatal(err)
	}
	svc := &fakeService{store: store, owner: "owner-1", snapshot: &licensing.AuthoritySnapshot{
		Binding:  licensing.Binding{OwnerID: "owner-1", OrderID: "order-1", LicenseID: "lic-1", InstanceID: "inst-1"},
		Revision: 1, EntitlementEnd: cw02Now + 10000, Status: "active",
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
	execAll(t, db,
		`INSERT INTO instance_registrations VALUES('https://openwises.com','`+testSiteID+`','inst-1','owner-1','order-1','lic-1','dev-1',1)`,
		`INSERT INTO instance_network_policy VALUES('inst-1','owner-1','dev-1',1,100)`,
		store.SQL(`INSERT INTO desktop_devices VALUES('dev-1','https://openwises.com','`+testSiteID+`','`+identity.InstanceClientID+`','owner-1','owner-1','jkt-1','stamp','license:heartbeat',1,`+itoa(cw02Now+100000)+`,1,NULL)`),
	)
	provider := &cw02Provider{}
	broker, err := NewTunnelBroker(svc, fa, reports, provider, "", true)
	if err != nil {
		t.Fatal(err)
	}
	if err := broker.Initialize(); err != nil {
		t.Fatal(err)
	}
	w := &f3World{db: db, fa: fa, store: store, svc: svc, reports: reports, broker: broker,
		provider: provider, pub: &f3Pub{}, ver: &f3Ver{}, clock: cw02Now,
		auth: &f3Authority{snaps: []*connectivity.AuthoritySnapshot{f3Snap()}}}
	w.regPath = filepath.Join(t.TempDir(), "reg.db")
	w.reg = w.openRegistry(t, true)
	if _, err := w.reg.Enroll("inst-1", "owner-1", []string{"8.8.8.8"}, nil, nil, true); err != nil {
		t.Fatal(err)
	}
	ports := connectivity.ReconcilePorts{Verifier: w.ver, Publisher: w.pub, Tunnel: broker}
	if res, err := w.reg.Reconcile("inst-1", "owner-1", ports); err != nil || res != "published" {
		t.Fatalf("setup reconcile = %q %v", res, err)
	}
	w.reset()
	return w
}

func (w *f3World) openRegistry(t *testing.T, enabled bool) *connectivity.Registry {
	t.Helper()
	reg, err := connectivity.NewRegistry(w.regPath, "example.invalid", w.auth,
		func() int64 { return w.clock }, enabled, "tunnel", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { reg.Close() })
	if err := reg.Initialize(); err != nil {
		t.Fatal(err)
	}
	return reg
}

func (w *f3World) reset() {
	w.provider.ensure, w.provider.disable = 0, 0
	*w.pub = f3Pub{}
	w.ver.calls = 0
	w.auth.calls = 0
}

func (w *f3World) bomb() *f3Bomb { return &f3Bomb{touched: &w.touched} }

func (w *f3World) seed(t *testing.T, age int64, payload string) {
	t.Helper()
	execAll(t, w.db, `INSERT INTO instance_network_queue(instance_id,owner_id,device_id,sequence,seen_at,payload,digest,published_sequence,next_at,attempts,lease,lease_until,published_digest)
		VALUES('inst-1','owner-1','dev-1',1,`+itoa(cw02Now-age)+`,'`+payload+`','d1',0,0,0,NULL,0,'')`)
}

func (w *f3World) delivery(t *testing.T) string {
	t.Helper()
	var out string
	err := w.db.QueryRow(`SELECT device_id||'|'||tunnel_id||'|'||usable||'|'||updated_at||'|'||envelope FROM instance_connector_delivery WHERE instance_id='inst-1'`).Scan(&out)
	if err == sql.ErrNoRows {
		return "absent"
	}
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func (w *f3World) usable(t *testing.T) int64 {
	t.Helper()
	var u int64
	if err := w.db.QueryRow(`SELECT usable FROM instance_connector_delivery WHERE instance_id='inst-1'`).Scan(&u); err != nil {
		t.Fatal(err)
	}
	return u
}

func (w *f3World) sched(t *testing.T, cap *f3Capture) *ProviderScheduler {
	t.Helper()
	s, err := NewProviderScheduler(w.reports, w.reg, w.pub, nil, w.ver, nil, w.broker, true)
	if err != nil {
		t.Fatal(err)
	}
	s.SetLogger(cap.logf)
	return s
}

func f3Suspend(reason string) string { return "hub.scheduler.suspend reason=" + reason }
func f3Skipped(reason, outcome string) string {
	return "hub.scheduler.cleanup_skipped reason=" + reason + " step=tunnel_suspend outcome=" + outcome
}

type f3Want struct {
	lines           []string
	disable         int
	ensure          int // -1 = not asserted
	snapshotCalls   int // -1 = not asserted
	withdraw        int // -1 = not asserted
	withdrawCurrent int
	deliveryKept    bool // delivery row byte-unchanged
	published       int
}

func (w *f3World) check(t *testing.T, cap *f3Capture, before string, res TickResult, want f3Want) {
	t.Helper()
	cap.mu.Lock()
	lines, bad := append([]string(nil), cap.lines...), cap.bad
	cap.mu.Unlock()
	if !reflect.DeepEqual(lines, want.lines) {
		t.Errorf("log lines =\n  %q\nwant\n  %q", lines, want.lines)
	}
	if bad != 0 {
		t.Errorf("logger received %d non-string args", bad)
	}
	if res.Published != want.published {
		t.Errorf("published = %d, want %d", res.Published, want.published)
	}
	if w.provider.disable != want.disable {
		t.Errorf("provider Disable calls = %d, want %d", w.provider.disable, want.disable)
	}
	if want.ensure >= 0 && w.provider.ensure != want.ensure {
		t.Errorf("provider Ensure calls = %d, want %d", w.provider.ensure, want.ensure)
	}
	if want.snapshotCalls >= 0 && w.auth.calls != want.snapshotCalls {
		t.Errorf("authority snapshot calls = %d, want %d (Enroll/Reconcile reached?)", w.auth.calls, want.snapshotCalls)
	}
	if want.withdraw >= 0 && w.pub.withdraw != want.withdraw {
		t.Errorf("publisher Withdraw calls = %d, want %d", w.pub.withdraw, want.withdraw)
	}
	if w.pub.withdrawCurrent != want.withdrawCurrent {
		t.Errorf("publisher WithdrawCurrent calls = %d, want %d", w.pub.withdrawCurrent, want.withdrawCurrent)
	}
	after := w.delivery(t)
	if want.deliveryKept && after != before {
		t.Errorf("delivery row changed: %q -> %q", before, after)
	}
	if want.disable > 0 && w.usable(t) != 0 {
		t.Errorf("legacy Suspend after Disable must leave usable=0")
	}
	if n := w.touched.Load(); n != 0 {
		t.Errorf("sensitive value formatted %d times", n)
	}
	for _, l := range lines {
		for _, s := range []string{f3Marker, "inst-", "owner", "dev-", "PANIC", "%!"} {
			if strings.Contains(l, s) {
				t.Errorf("log line %q carries forbidden %q", l, s)
			}
		}
	}
}

func f3Legacy(reason string) f3Want {
	return f3Want{lines: []string{f3Suspend(reason)}, disable: 1, ensure: -1, snapshotCalls: -1, withdraw: -1, withdrawCurrent: 1}
}

// T1-T3, T5, T7, R2/R3 Deny sites, Unclassified, CW02 regression.
func TestF3aSchedulerMatrix(t *testing.T) {
	revoke := func(t *testing.T, w *f3World) {
		execAll(t, w.db, w.store.SQL(`UPDATE desktop_devices SET revoked_at=1 WHERE id='dev-1'`))
	}
	snaps := func(w *f3World, mut ...func(*connectivity.AuthoritySnapshot)) {
		w.auth.snaps = nil
		for _, m := range mut {
			s := f3Snap()
			if m != nil {
				m(s)
			}
			w.auth.snaps = append(w.auth.snaps, s)
		}
	}
	inactive := func(s *connectivity.AuthoritySnapshot) { s.Status = "inactive" }
	order2 := func(s *connectivity.AuthoritySnapshot) { s.Binding.OrderID = "order-2" }
	rev2 := func(s *connectivity.AuthoritySnapshot) { s.Revision = 2 }

	freshness := f3Legacy("freshness_invalid")
	freshness.snapshotCalls = 0
	freshness.ensure = 0
	freshness.withdraw = 0

	authDenied := f3Legacy("authority_denied")

	cases := []struct {
		name    string
		age     int64
		payload string
		arm     func(t *testing.T, w *f3World)
		want    f3Want
	}{
		// T1: native soft-refuse persisted revoked_at, policy and
		// registration still match (Allowed=true), report stale.
		{"T1_revoked_device_stale", FreshnessWindow + 1, "", revoke, freshness},
		{"T2_stale", FreshnessWindow + 1, "", nil, freshness},
		{"T3_future", -1, "", nil, freshness},
		// T5 L reasons: listing withdraw only, 0 provider calls.
		{"T5_payload_invalid", 10, "not-json", nil, f3Want{
			lines:  []string{f3Suspend("payload_invalid"), f3Skipped("payload_invalid", "skipped_listing")},
			ensure: 0, snapshotCalls: 0, withdraw: 0, withdrawCurrent: 1, deliveryKept: true}},
		{"T5_panic_in_enroll_no_deny", 10, "", func(t *testing.T, w *f3World) {
			w.auth.panicAt, w.auth.panicVal = 1, w.bomb()
		}, f3Want{
			lines:  []string{f3Suspend("process_panic"), f3Skipped("process_panic", "skipped_listing")},
			ensure: 0, snapshotCalls: 1, withdraw: 0, withdrawCurrent: 1, deliveryKept: true}},
		{"T5_panic_in_reconcile_tunnel_step_no_deny", 10, "", func(t *testing.T, w *f3World) {
			w.provider.hook = func() { panic(w.bomb()) }
		}, f3Want{
			lines:  []string{f3Suspend("process_panic"), f3Skipped("process_panic", "skipped_listing")},
			ensure: 1, snapshotCalls: -1, withdraw: 0, withdrawCurrent: 1, deliveryKept: true}},
		// T7: inner authority refusal returns ("retry", nil): new R
		// site, listing withdraw only, no tunnel call.
		{"T7_inner_deny_retry_nil", 10, "", revoke, f3Want{
			lines:  []string{f3Suspend("authority_denied_retry"), f3Skipped("authority_denied_retry", "skipped_new_deny_parked")},
			ensure: 0, snapshotCalls: -1, withdraw: 1, withdrawCurrent: 1, deliveryKept: true}},
		// R2/R3 legacy Deny sites -> authority_denied, legacy Disable.
		{"Deny_enroll_live", 10, "", func(t *testing.T, w *f3World) { snaps(w, inactive) }, authDenied},
		{"Deny_enroll_reassignment", 10, "", func(t *testing.T, w *f3World) { snaps(w, order2) }, authDenied},
		{"Deny_reconcile_live", 10, "", func(t *testing.T, w *f3World) { snaps(w, nil, inactive) }, authDenied},
		{"Deny_reconcile_stale_registration", 10, "", func(t *testing.T, w *f3World) { snaps(w, nil, rev2) }, authDenied},
		// live() passes (owner equal), stored row order differs.
		{"Deny_reconcile_binding_mismatch", 10, "", func(t *testing.T, w *f3World) { snaps(w, nil, order2) }, authDenied},
		{"Deny_inner_cleanup_error", 10, "", func(t *testing.T, w *f3World) {
			revoke(t, w)
			w.pub.withdrawErr = errors.New("withdraw failed")
		}, authDenied},
		{"Deny_inner_cleanup_panic", 10, "", func(t *testing.T, w *f3World) {
			revoke(t, w)
			w.pub.withdrawPanic = w.bomb()
		}, authDenied},
		// Unclassified stays legacy R under its old reason.
		{"Unclassified_enroll_snapshot_error", 10, "", func(t *testing.T, w *f3World) { w.auth.errAt = 1 }, f3Legacy("enroll_failed")},
		{"Unclassified_reconcile_snapshot_error", 10, "", func(t *testing.T, w *f3World) { w.auth.errAt = 2 }, f3Legacy("reconcile_failed")},
		// CW02 regression: provider-forged refusal or sentinel text is
		// never Deny; transient retry, no suspendPath at all.
		{"CW02_provider_forged_device_revoked", 10, "", func(t *testing.T, w *f3World) {
			w.provider.err = identity.NewPairingError("device_revoked", 403)
		}, f3Want{lines: nil, ensure: 1, snapshotCalls: -1, withdraw: 0, withdrawCurrent: 0, deliveryKept: true}},
		{"CW02_provider_sentinel_text", 10, "", func(t *testing.T, w *f3World) {
			w.provider.err = errors.New("registry permission denied: Binding mismatch")
		}, f3Want{lines: nil, ensure: 1, snapshotCalls: -1, withdraw: 0, withdrawCurrent: 0, deliveryKept: true}},
	}
	for _, c := range cases {
		c := c
		t.Run(c.name, func(t *testing.T) {
			w := newF3World(t)
			payload := c.payload
			if payload == "" {
				payload = `["8.8.8.8"]`
			}
			w.seed(t, c.age, payload)
			if c.arm != nil {
				c.arm(t, w)
			}
			before := w.delivery(t)
			cap := &f3Capture{}
			s := w.sched(t, cap)
			res, err, escaped := boundedTick(s, 10)
			if escaped != nil || err != nil || res.Processed != 1 {
				t.Fatalf("tick = %+v err=%v escaped=%v", res, err != nil, escaped != nil)
			}
			w.check(t, cap, before, res, c.want)
		})
	}
}

// Registry disabled: the Enroll "Onboarding disabled" site is Deny.
// Registry.Suspend also refuses (disabled) and is recorded as an error.
func TestF3aSchedulerEnrollDisabledDeny(t *testing.T) {
	w := newF3World(t)
	w.reg = w.openRegistry(t, false)
	w.seed(t, 10, `["8.8.8.8"]`)
	before := w.delivery(t)
	cap := &f3Capture{}
	res, err, escaped := boundedTick(w.sched(t, cap), 10)
	if escaped != nil || err != nil || res.Processed != 1 {
		t.Fatalf("tick = %+v err=%v escaped=%v", res, err != nil, escaped != nil)
	}
	want := f3Legacy("authority_denied")
	want.lines = append(want.lines, "hub.scheduler.cleanup_failed reason=authority_denied step=registry_suspend outcome=error")
	w.check(t, cap, before, res, want)
}

// T4/T8: freshness ages 0 and 600 proceed and publish (601 and -1 are
// legacy R in the matrix above).
func TestF3aFreshnessWindowUnchanged(t *testing.T) {
	for _, age := range []int64{0, FreshnessWindow} {
		age := age
		t.Run(fmt.Sprint("age", age), func(t *testing.T) {
			w := newF3World(t)
			w.seed(t, age, `["8.8.8.8"]`)
			cap := &f3Capture{}
			res, err, escaped := boundedTick(w.sched(t, cap), 10)
			if escaped != nil || err != nil || res.Processed != 1 {
				t.Fatalf("tick = %+v err=%v escaped=%v", res, err != nil, escaped != nil)
			}
			w.check(t, cap, "", res, f3Want{lines: nil, ensure: 1, snapshotCalls: -1, withdraw: 0, withdrawCurrent: 0, published: 1})
		})
	}
}

// T6: Allowed=false with A.Now panicking -> consent_not_allowed legacy R;
// process never calls A.Now on a known-deny job.
func TestF3aKnownDenyBeforeNow(t *testing.T) {
	w := newF3World(t)
	w.seed(t, 10, `["8.8.8.8"]`)
	execAll(t, w.db, `UPDATE instance_network_policy SET allowed=0 WHERE instance_id='inst-1'`)
	cap := &f3Capture{}
	s := w.sched(t, cap)
	jobs, err := w.reports.ClaimJobs(1)
	if err != nil || len(jobs) != 1 || jobs[0].Allowed {
		t.Fatalf("claim = %d %v", len(jobs), err)
	}
	pn := &f3PanicNow{fakeAccounts: w.fa}
	w.reports.A = pn
	var success bool
	func() {
		defer func() {
			if r := recover(); r != nil {
				t.Errorf("process escaped a panic")
			}
		}()
		success = s.process(jobs[0])
	}()
	w.reports.A = w.fa
	if success {
		t.Errorf("process success = true")
	}
	if n := pn.nowCalls.Load(); n != 0 {
		t.Errorf("A.Now called %d times on a known-deny job", n)
	}
	w.check(t, cap, "", TickResult{}, f3Want{lines: []string{f3Suspend("consent_not_allowed")}, disable: 1, ensure: 0, snapshotCalls: 0, withdraw: 0, withdrawCurrent: 1})
	if _, err := w.reports.Finish(jobs[0], false); err != nil {
		t.Fatal(err)
	}
}
