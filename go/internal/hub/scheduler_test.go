package hub

import (
	"crypto/sha256"
	"database/sql"
	"openwises/platform/internal/identity"
	"strings"
	"testing"

	"openwises/platform/internal/connectivity"
	"openwises/platform/internal/licensing"
)

// --- scheduler/report integration over a real identity store ---

type fakeRegistry struct {
	enrolled   int
	reconciled int
	suspended  []string
	touched    int
}

func (f *fakeRegistry) Enroll(instanceID, owner string, local []string, routerWAN, observedEgress *string, consent bool) (map[string]any, error) {
	f.enrolled++
	return map[string]any{}, nil
}
func (f *fakeRegistry) Reconcile(instanceID, owner string, ports connectivity.ReconcilePorts) (string, error) {
	f.reconciled++
	return "published", nil
}
func (f *fakeRegistry) Suspend(instanceID, owner string) error {
	f.suspended = append(f.suspended, instanceID)
	return nil
}
func (f *fakeRegistry) TouchPublication(instanceID, owner string) (map[string]any, error) {
	f.touched++
	return map[string]any{"hostname": "nvn.example.com"}, nil
}
func (f *fakeRegistry) RouteMode() string { return "tunnel" }

type fakePublisher struct{ withdrawn int }

func (f *fakePublisher) Publish(instanceID, hostname, operation string, checked int64) error {
	return nil
}
func (f *fakePublisher) Withdraw(instanceID, operation string) error { return nil }
func (f *fakePublisher) WithdrawCurrent(instanceID, owner string) error {
	f.withdrawn++
	return nil
}

type fakeVerifier struct{}

func (f *fakeVerifier) Check(row map[string]any, challenge string) (map[string]any, error) {
	return map[string]any{"https_ok": true}, nil
}
func (f *fakeVerifier) TimeoutSeconds() float64 { return 3 }

func seedQueue(t *testing.T, db *sql.DB, instanceID string, allowed int, sequence int64, digest, publishedDigest string, seenAt int64) {
	t.Helper()
	// These scheduler fixtures represent an activated current identity,
	// not merely a registration with a made-up device ID.
	execAll(t, db, strings.ReplaceAll(identity.GrantSchema, "desktop_", "instance_identity_"))
	execAll(t, db, `INSERT OR IGNORE INTO instance_identity_devices VALUES('dev-1','https://openwises.com','`+testSiteID+`','`+identity.InstanceClientID+`','owner-1','owner-1','jkt-1','stamp','license:heartbeat',1,`+itoa(seenAt+100000)+`,1,NULL)`)
	execAll(t, db,
		`INSERT INTO instance_registrations(issuer, site_id, instance_id, owner_id, order_id, license_id, device_id, binding_revision)
		   VALUES('https://openwises.com','a2fdd6c4-455f-4bb4-8c50-e4e6cee2adc5','`+instanceID+`','owner-1','order-1','lic-1','dev-1',1)`,
		`INSERT INTO instance_network_policy VALUES('`+instanceID+`','owner-1','dev-1',`+itoa(int64(allowed))+`,100)`,
		`INSERT INTO instance_network_queue(instance_id,owner_id,device_id,sequence,seen_at,payload,digest,published_sequence,next_at,attempts,lease,lease_until,published_digest)
		   VALUES('`+instanceID+`','owner-1','dev-1',`+itoa(sequence)+`,`+itoa(seenAt)+`,'["8.8.8.8"]','`+digest+`',0,0,0,NULL,0,'`+publishedDigest+`')`,
	)
}

func TestSchedulerFlow(t *testing.T) {
	db, dsn := openTestDBPath(t)
	now := int64(1700000000)
	fa := &fakeAccounts{db: db, now: now}
	store := newTestStore(t, dsn, now)
	svc := &fakeService{
		store: store,
		owner: "owner-1",
		snapshot: &licensing.AuthoritySnapshot{
			Binding:  licensing.Binding{OwnerID: "owner-1", OrderID: "order-1", LicenseID: "lic-1", InstanceID: "inst-1"},
			Revision: 1, EntitlementEnd: now + 10000, Status: "active",
		},
	}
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
	registry := &fakeRegistry{}
	publisher := &fakePublisher{}
	scheduler, err := NewProviderScheduler(reports, registry, publisher, nil, &fakeVerifier{}, nil, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := scheduler.Tick(0); err == nil {
		t.Error("tick limit 0 accepted")
	}
	if _, err := scheduler.Tick(26); err == nil {
		t.Error("tick limit 26 accepted")
	}

	// Full chain: fresh, allowed, digest not yet published.
	seedQueue(t, db, "inst-1", 1, 1, "digest-a", "", now-10)
	res, err := scheduler.Tick(10)
	if err != nil || res.Processed != 1 || res.Published != 1 {
		t.Fatalf("tick = %+v %v", res, err)
	}
	if registry.enrolled != 1 || registry.reconciled != 1 {
		t.Errorf("enroll/reconcile = %d/%d", registry.enrolled, registry.reconciled)
	}
	var publishedSeq int64
	var publishedDigest string
	if err := db.QueryRow(`SELECT published_sequence, published_digest FROM instance_network_queue WHERE instance_id='inst-1'`).Scan(&publishedSeq, &publishedDigest); err != nil {
		t.Fatal(err)
	}
	if publishedSeq != 1 || publishedDigest != "digest-a" {
		t.Errorf("queue after publish: seq=%d digest=%q", publishedSeq, publishedDigest)
	}
	if !reports.Visible("inst-1") {
		t.Error("published instance not visible")
	}

	// Steady shortcut: same digest reported again.
	execAll(t, db, `UPDATE instance_network_queue SET sequence=2, seen_at=`+itoa(now-5)+`, next_at=0 WHERE instance_id='inst-1'`)
	res, err = scheduler.Tick(10)
	if err != nil || res.Published != 1 {
		t.Fatalf("steady tick = %+v %v", res, err)
	}
	if registry.touched != 1 || registry.enrolled != 1 {
		t.Errorf("steady path used enroll: touched=%d enrolled=%d", registry.touched, registry.enrolled)
	}

	// Withdrawn consent: suspend path, nothing published.
	seedQueue(t, db, "inst-2", 0, 1, "digest-b", "", now-10)
	res, err = scheduler.Tick(10)
	if err != nil || res.Processed != 1 || res.Published != 0 {
		t.Fatalf("suspend tick = %+v %v", res, err)
	}
	if len(registry.suspended) != 1 || registry.suspended[0] != "inst-2" {
		t.Errorf("suspended = %v", registry.suspended)
	}
	if reports.Visible("inst-2") {
		t.Error("withdrawn instance visible")
	}
	// No policy at all: manual publication stays visible (Python rule).
	if !reports.Visible("inst-manual") {
		t.Error("manual instance should remain visible")
	}
}

func TestTunnelAllocationVector(t *testing.T) {
	db, dsn := openTestDBPath(t)
	now := int64(1700000000)
	fa := &fakeAccounts{db: db, now: now}
	store := newTestStore(t, dsn, now)
	svc := &fakeService{store: store}
	reports, err := NewNetworkReports(svc, fa, true)
	if err != nil {
		t.Fatal(err)
	}
	provider := &fakeConnectorProvider{}
	broker, err := NewTunnelBroker(svc, fa, reports, provider, "", false)
	if err != nil {
		t.Fatal(err)
	}
	want := sha256.Sum256([]byte(`["https://openwises.com","a2fdd6c4-455f-4bb4-8c50-e4e6cee2adc5","inst-1"]`))
	if got := broker.Allocation("inst-1"); got != hexOf(want[:]) {
		t.Errorf("allocation = %s", got)
	}
	// Disabled broker: ensure is not_found, suspend is a no-op.
	if _, err := broker.Ensure(map[string]any{"instance_id": "inst-1"}, "op"); err == nil {
		t.Error("disabled ensure accepted")
	}
	if err := broker.Suspend("inst-1", "owner-1"); err != nil {
		t.Errorf("disabled suspend: %v", err)
	}
	if provider.disabled != 0 {
		t.Error("disabled suspend called provider")
	}
}

type fakeConnectorProvider struct{ disabled int }

func (f *fakeConnectorProvider) Ensure(allocation, hostname, deviceID, localOrigin, operation string) (map[string]any, error) {
	return map[string]any{
		"tunnel_id": "45f29561-d413-4d5e-869e-9c93c82d7c84",
		"hostname":  hostname,
		"token":     "abcdefghijklmnop",
		"connected": true,
	}, nil
}
func (f *fakeConnectorProvider) Disable(allocation string) error { f.disabled++; return nil }
func (f *fakeConnectorProvider) TimeoutSeconds() float64         { return 3 }

func hexOf(b []byte) string {
	const hexd = "0123456789abcdef"
	out := make([]byte, 0, len(b)*2)
	for _, c := range b {
		out = append(out, hexd[c>>4], hexd[c&15])
	}
	return string(out)
}

var _ = sql.ErrNoRows
