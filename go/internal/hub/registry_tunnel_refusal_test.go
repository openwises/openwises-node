package hub

// Q19/CW02 (#23): the three decisive refusals produced by the real
// internal tunnel authority (TunnelBroker.Ensure, tunnels.go
// network_consent_required / device_revoked / binding_changed, all
// 403) reach connectivity.Registry.Reconcile at the tunnel_ensure
// step and must withdraw like an authority failure. Every other
// shape (unknown code, wrapped, plain text, other status, other
// step, provider/network error) stays on the R11 transient path.
// The positive values come from the real broker over a synthetic
// private SQLite; only the provider, DNS, verifier and publisher
// are fake bounded ports.

import (
	"errors"
	"fmt"
	"path/filepath"
	"testing"

	"openwises/platform/internal/connectivity"
	"openwises/platform/internal/identity"
	"openwises/platform/internal/licensing"
)

type cw02Authority struct {
	snaps []*connectivity.AuthoritySnapshot
	calls int
}

func (a *cw02Authority) Snapshot(instanceID string) (*connectivity.AuthoritySnapshot, error) {
	i := a.calls
	if i >= len(a.snaps) {
		i = len(a.snaps) - 1
	}
	a.calls++
	s := *a.snaps[i]
	b := *s.Binding
	s.Binding = &b
	return &s, nil
}

type cw02Publisher struct {
	publish, withdraw int
	publishErr        error
	withdrawErr       error
}

func (p *cw02Publisher) Publish(instanceID, hostname, operation string, checked int64) error {
	p.publish++
	return p.publishErr
}
func (p *cw02Publisher) Withdraw(instanceID, operation string) error {
	p.withdraw++
	return p.withdrawErr
}

type cw02DNS struct {
	calls int
	err   error
}

func (d *cw02DNS) Ensure(hostname, target, operation string) error { d.calls++; return d.err }

type cw02Verifier struct {
	calls int
	err   error
}

func (v *cw02Verifier) Check(row map[string]any, challenge string) (map[string]any, error) {
	v.calls++
	if v.err != nil {
		return nil, v.err
	}
	return map[string]any{
		"instance_id": row["instance_id"], "hostname": row["hostname"],
		"generation": row["generation"], "challenge": challenge, "https_ok": true,
	}, nil
}

type cw02Provider struct {
	ensure, disable int
	err             error
	hook            func()
}

func (p *cw02Provider) Ensure(allocation, hostname, deviceID, localOrigin, operation string) (map[string]any, error) {
	p.ensure++
	if p.hook != nil {
		p.hook()
	}
	if p.err != nil {
		return nil, p.err
	}
	return map[string]any{
		"tunnel_id": "45f29561-d413-4d5e-869e-9c93c82d7c84",
		"hostname":  hostname, "token": "abcdefghijklmnop", "connected": true,
	}, nil
}
func (p *cw02Provider) Disable(allocation string) error { p.disable++; return nil }
func (p *cw02Provider) TimeoutSeconds() float64         { return 3 }

// cw02FixedTunnel is an untrusted TunnelPort (not the broker).
type cw02FixedTunnel struct{ err error }

func (f *cw02FixedTunnel) Ensure(row map[string]any, operation string) (map[string]any, error) {
	return nil, f.err
}

type cw02World struct {
	host     string
	svc      *fakeService
	store    *identity.Store
	broker   *TunnelBroker
	provider *cw02Provider
	auth     *cw02Authority
	reg      *connectivity.Registry
	pub      *cw02Publisher
	dns      *cw02DNS
	ver      *cw02Verifier
	tunnel   connectivity.TunnelPort
	clock    int64
	exec     func(stmts ...string)
}

const cw02Now = int64(1700000000)

func newCW02World(t *testing.T, route string) *cw02World {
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
	w := &cw02World{
		svc: svc, store: store, broker: broker, provider: provider,
		pub: &cw02Publisher{}, dns: &cw02DNS{}, ver: &cw02Verifier{}, clock: cw02Now,
	}
	w.exec = func(stmts ...string) { t.Helper(); execAll(t, db, stmts...) }
	w.auth = &cw02Authority{snaps: []*connectivity.AuthoritySnapshot{{
		Status: "active", EntitlementEnd: cw02Now + 10000, Revision: 1,
		Binding: &licensing.Binding{OwnerID: "owner-1", OrderID: "order-1", LicenseID: "lic-1", InstanceID: "inst-1"},
	}}}
	reg, err := connectivity.NewRegistry(filepath.Join(t.TempDir(), "reg.db"), "example.invalid", w.auth,
		func() int64 { return w.clock }, true, route, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { reg.Close() })
	if err := reg.Initialize(); err != nil {
		t.Fatal(err)
	}
	row, err := reg.Enroll("inst-1", "owner-1", []string{"8.8.8.8"}, nil, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	w.host = row["hostname"].(string)
	w.reg = reg
	w.tunnel = broker
	return w
}

func (w *cw02World) ports() connectivity.ReconcilePorts {
	return connectivity.ReconcilePorts{DNS: w.dns, Verifier: w.ver, Publisher: w.pub, Tunnel: w.tunnel}
}

func (w *cw02World) reconcile() (string, error) {
	return w.reg.Reconcile("inst-1", "owner-1", w.ports())
}

// publishFirst drives one full successful reconcile so the
// publication flag and checked_at are live, then zeroes counters.
func (w *cw02World) publishFirst(t *testing.T) {
	t.Helper()
	res, err := w.reconcile()
	if err != nil || res != "published" {
		t.Fatalf("setup reconcile = %q %v", res, err)
	}
	if e, _ := w.reg.PublicEntry("inst-1"); e == nil {
		t.Fatal("setup: not publicly visible")
	}
	*w.pub = cw02Publisher{publishErr: w.pub.publishErr, withdrawErr: w.pub.withdrawErr}
	w.provider.ensure, w.provider.disable = 0, 0
	w.dns.calls, w.ver.calls = 0, 0
}

func (w *cw02World) state(t *testing.T) (string, any) {
	t.Helper()
	e, err := w.reg.PublicEntry("inst-1")
	if err != nil {
		t.Fatal(err)
	}
	if e == nil {
		return "hidden", nil
	}
	return "visible", e["checked_at"]
}

// brokerRefusal calls the real producer directly and returns its
// refusal, proving the exact value Reconcile will see.
func (w *cw02World) brokerRefusal(t *testing.T) *identity.PairingError {
	t.Helper()
	row := map[string]any{"instance_id": "inst-1", "owner_id": "owner-1", "hostname": w.host}
	_, err := w.broker.Ensure(row, "probe-op")
	var pe *identity.PairingError
	if !errors.As(err, &pe) || err.Error() != pe.Code {
		t.Fatalf("producer returned %T %v, want a *identity.PairingError refusal", err, err)
	}
	return pe
}

func (w *cw02World) delivery(t *testing.T) string {
	t.Helper()
	var out string
	err := w.broker.A.DB().QueryRow(`SELECT device_id||'|'||tunnel_id||'|'||usable||'|'||updated_at||'|'||envelope FROM instance_connector_delivery WHERE instance_id='inst-1'`).Scan(&out)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func expectWithdrawRetry(t *testing.T, w *cw02World, res string, err error) {
	t.Helper()
	if err != nil || res != "retry" {
		t.Fatalf("reconcile = %q %v, want retry nil", res, err)
	}
	if w.pub.withdraw != 1 {
		t.Errorf("withdraw calls = %d, want 1 (authority refusal must withdraw)", w.pub.withdraw)
	}
	if w.pub.publish != 0 {
		t.Errorf("publish calls = %d, want 0", w.pub.publish)
	}
	if vis, _ := w.state(t); vis != "hidden" {
		t.Errorf("public entry %s after refusal", vis)
	}
}

func expectTransientRetry(t *testing.T, w *cw02World, res string, err error) {
	t.Helper()
	if err != nil || res != "retry" {
		t.Fatalf("reconcile = %q %v, want retry nil", res, err)
	}
	if w.pub.withdraw != 0 {
		t.Errorf("withdraw calls = %d, want 0 (transient must keep the publication flag)", w.pub.withdraw)
	}
	if w.pub.publish != 0 {
		t.Errorf("publish calls = %d, want 0", w.pub.publish)
	}
}

func TestCW02RealBrokerRefusalsWithdraw(t *testing.T) {
	cases := []struct {
		name         string
		code         string
		arm          func(w *cw02World)
		providerWant int
	}{
		{"network_consent_required", "network_consent_required", func(w *cw02World) {
			w.exec(`UPDATE instance_network_policy SET allowed=0 WHERE instance_id='inst-1'`)
		}, 0},
		{"device_revoked", "device_revoked", func(w *cw02World) {
			w.exec(w.store.SQL(`UPDATE desktop_devices SET revoked_at=1 WHERE id='dev-1'`))
		}, 0},
		{"binding_changed_snapshot", "binding_changed", func(w *cw02World) {
			w.provider.hook = func() {
				s := *w.svc.snapshot
				s.Revision = 2
				w.svc.snapshot = &s
			}
		}, 1},
		{"binding_changed_delivery", "binding_changed", func(w *cw02World) {
			w.exec(`UPDATE instance_connector_delivery SET updated_at=` + itoa(cw02Now+100) + ` WHERE instance_id='inst-1'`)
		}, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := newCW02World(t, "tunnel")
			w.publishFirst(t)
			tc.arm(w)
			before := w.delivery(t)
			res, err := w.reconcile()
			expectWithdrawRetry(t, w, res, err)
			if after := w.delivery(t); after != before {
				t.Errorf("delivery row changed by refused ensure: %q -> %q", before, after)
			}
			if tc.providerWant == 0 && w.provider.ensure != 0 {
				t.Errorf("provider ensure calls = %d, want 0", w.provider.ensure)
			}
			if tc.providerWant == 1 && w.provider.ensure != 1 {
				t.Errorf("provider ensure calls = %d, want 1", w.provider.ensure)
			}
			if w.provider.disable != 0 || w.dns.calls != 0 || w.ver.calls != 0 {
				t.Errorf("side effects disable=%d dns=%d verifier=%d, want 0", w.provider.disable, w.dns.calls, w.ver.calls)
			}
			// Source proof: the real producer returns exactly this value.
			w.provider.hook = nil
			if tc.name == "binding_changed_snapshot" {
				w.provider.hook = func() {
					s := *w.svc.snapshot
					s.Revision++
					w.svc.snapshot = &s
				}
			}
			pe := w.brokerRefusal(t)
			if pe.Code != tc.code || pe.Status != 403 {
				t.Errorf("producer refusal = %s/%d, want %s/403", pe.Code, pe.Status, tc.code)
			}
		})
	}
}

func TestCW02WithdrawFailureOrder(t *testing.T) {
	w := newCW02World(t, "tunnel")
	w.publishFirst(t)
	w.exec(`UPDATE instance_network_policy SET allowed=0 WHERE instance_id='inst-1'`)
	werr := errors.New("withdraw failed")
	w.pub.withdrawErr = werr
	res, err := w.reconcile()
	if res != "" || !errors.Is(err, werr) {
		t.Fatalf("reconcile = %q %v, want \"\" withdraw error", res, err)
	}
	if w.pub.withdraw != 1 {
		t.Errorf("withdraw calls = %d, want 1", w.pub.withdraw)
	}
	// updateReserved is not reached after a failed withdraw: the row
	// keeps its published state and checked_at.
	w.pub.withdrawErr = nil
	if vis, _ := w.state(t); vis != "visible" {
		t.Errorf("row state changed after failed withdraw: %s", vis)
	}
}

func TestCW02TransientControls(t *testing.T) {
	fixed := func(err error) func(w *cw02World) {
		return func(w *cw02World) { w.tunnel = &cw02FixedTunnel{err: err} }
	}
	cases := []struct {
		name  string
		route string
		arm   func(w *cw02World)
	}{
		{"unknown_code_same_type_status", "tunnel", fixed(identity.NewPairingError("license_inactive", 403))},
		{"unknown_code_connector_pending", "tunnel", fixed(identity.NewPairingError("connector_pending", 409))},
		{"wrapped_device_revoked", "tunnel", fixed(fmt.Errorf("tunnel: %w", identity.NewPairingError("device_revoked", 403)))},
		{"double_wrapped_binding_changed", "tunnel", fixed(fmt.Errorf("a: %w", fmt.Errorf("b: %w", identity.NewPairingError("binding_changed", 403))))},
		{"plain_error_same_text", "tunnel", fixed(errors.New("device_revoked"))},
		{"plain_error_consent_text", "tunnel", fixed(errors.New("network_consent_required"))},
		{"same_code_status_401", "tunnel", fixed(identity.NewPairingError("device_revoked", 401))},
		{"same_code_status_0", "tunnel", fixed(identity.NewPairingError("binding_changed", 0))},
		{"typed_nil_pairing", "tunnel", fixed((*identity.PairingError)(nil))},
		{"provider_network_error", "tunnel", func(w *cw02World) { w.provider.err = errors.New("dial tcp: i/o timeout") }},
		{"provider_error_same_text", "tunnel", func(w *cw02World) { w.provider.err = errors.New("network_consent_required") }},
		{"provider_forged_device_revoked", "tunnel", func(w *cw02World) { w.provider.err = identity.NewPairingError("device_revoked", 403) }},
		{"provider_forged_consent", "tunnel", func(w *cw02World) { w.provider.err = identity.NewPairingError("network_consent_required", 403) }},
		{"provider_forged_binding_changed", "tunnel", func(w *cw02World) { w.provider.err = identity.NewPairingError("binding_changed", 403) }},
		{"dns_step_same_pairing", "direct", func(w *cw02World) { w.dns.err = identity.NewPairingError("device_revoked", 403) }},
		{"proof_step_same_pairing", "direct", func(w *cw02World) { w.ver.err = identity.NewPairingError("network_consent_required", 403) }},
		{"publish_step_same_pairing", "direct", func(w *cw02World) { w.pub.publishErr = identity.NewPairingError("binding_changed", 403) }},
		{"dns_network_error", "direct", func(w *cw02World) { w.dns.err = errors.New("lookup: SERVFAIL") }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := newCW02World(t, tc.route)
			w.publishFirst(t)
			tc.arm(w)
			res, err := w.reconcile()
			if tc.name == "publish_step_same_pairing" {
				if err != nil || res != "retry" || w.pub.withdraw != 0 || w.pub.publish != 1 {
					t.Fatalf("reconcile = %q %v withdraw=%d publish=%d, want retry/0/1", res, err, w.pub.withdraw, w.pub.publish)
				}
				return
			}
			expectTransientRetry(t, w, res, err)
			if w.provider.disable != 0 {
				t.Errorf("provider disable = %d, want 0", w.provider.disable)
			}
		})
	}
}

func TestCW02ExistingAuthorityRefusalStillWithdraws(t *testing.T) {
	w := newCW02World(t, "tunnel")
	w.publishFirst(t)
	base := *w.auth.snaps[0]
	changed := base
	changed.Revision = 1
	changed.EntitlementEnd = base.EntitlementEnd + 1
	w.auth.snaps = []*connectivity.AuthoritySnapshot{&base, &changed}
	w.auth.calls = 0
	res, err := w.reconcile()
	expectWithdrawRetry(t, w, res, err)
}

func TestCW02PublicEntry60sBoundary(t *testing.T) {
	w := newCW02World(t, "tunnel")
	w.publishFirst(t)
	w.clock = cw02Now + 60
	if e, err := w.reg.PublicEntry("inst-1"); err != nil || e == nil {
		t.Errorf("checked+60 entry = %v %v, want visible", e, err)
	}
	w.clock = cw02Now + 61
	if e, err := w.reg.PublicEntry("inst-1"); err != nil || e != nil {
		t.Errorf("checked+61 entry = %v %v, want hidden", e, err)
	}
	w.clock = cw02Now - 1
	if e, err := w.reg.PublicEntry("inst-1"); err != nil || e != nil {
		t.Errorf("future checked_at entry = %v %v, want hidden", e, err)
	}
}
