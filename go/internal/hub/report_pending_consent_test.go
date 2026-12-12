package hub

import (
	"testing"

	"openwises/platform/internal/identity"
)

// go-centre-39 regression: a fresh node whose consent was recorded at bind
// time (pending) must get its policy on the first report, or it never
// gets queued and never receives a public origin.
func TestReportAppliesPendingConsent(t *testing.T) {
	db, dsn := openTestDBPath(t)
	const now = int64(1794160000)
	store := newTestStore(t, dsn, now)
	if err := store.Initialize(); err != nil {
		t.Fatal(err)
	}
	reports := &NetworkReports{Service: &fakeService{store: store}, A: &fakeAccounts{db: db, now: now}, Enabled: true}
	if err := reports.Initialize(); err != nil {
		t.Fatal(err)
	}
	execAll(t, db,
		`INSERT INTO instance_network_consent_pending(instance_id,owner_id,created) VALUES('inst-1','owner-1',100)`,
		`INSERT INTO instance_network_consent_pending(instance_id,owner_id,created) VALUES('inst-2','owner-2',100)`,
		store.SQL(`INSERT INTO desktop_devices VALUES('dev-1','https://openwises.com','`+testSiteID+`','`+identity.InstanceClientID+`','owner-1','owner-1','jkt-1','stamp','license:heartbeat',1,`+itoa(now+100000)+`,1,NULL)`),
	)
	policy := func(instanceID, owner, device string) *identity.Row {
		t.Helper()
		var got *identity.Row
		if err := store.WithConn(func(c *identity.Conn) error {
			if err := c.BeginImmediate(); err != nil {
				return err
			}
			var err error
			got, err = reports.reportPolicy(c, store, instanceID, owner, device, now)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return got
	}
	if p := policy("inst-1", "owner-1", "dev-1"); p == nil || p.Int("allowed") != 1 || p.Str("device_id") != "dev-1" {
		t.Fatalf("pending consent not applied: %v", p)
	}
	// Only once: the pending row is gone, the policy stays.
	if p := policy("inst-1", "owner-1", "dev-1"); p == nil || p.Int("allowed") != 1 {
		t.Fatal("policy lost on second report")
	}
	// Another owner's pending consent is never applied for this device.
	if p := policy("inst-2", "owner-1", "dev-1"); p != nil {
		t.Fatalf("foreign pending applied: %v", p)
	}
	// No pending consent: no policy (the owner switched networking off).
	if p := policy("inst-3", "owner-1", "dev-1"); p != nil {
		t.Fatalf("policy without consent: %v", p)
	}
}

// The node's installer prints 「自动接入未开启」 only on
// network_consent_required, so that answer must mean the owner turned it
// off (or the platform suspended the node); with no recorded choice the
// -16 default (on) applies on the first report.
func TestReportAutoNetworkDefault(t *testing.T) {
	db, dsn := openTestDBPath(t)
	const now = int64(1794160000)
	store := newTestStore(t, dsn, now)
	if err := store.Initialize(); err != nil {
		t.Fatal(err)
	}
	reports := &NetworkReports{Service: &fakeService{store: store}, A: &fakeAccounts{db: db, now: now}, Enabled: true}
	if err := reports.Initialize(); err != nil {
		t.Fatal(err)
	}
	execAll(t, db,
		`CREATE TABLE IF NOT EXISTS node_auto_network(instance_id TEXT PRIMARY KEY, owner_id TEXT, enabled INTEGER, updated INTEGER, actor TEXT)`,
		`CREATE TABLE IF NOT EXISTS node_suspensions(instance_id TEXT PRIMARY KEY)`,
		`INSERT INTO node_auto_network VALUES('inst-off','owner-1',0,1,'owner-1')`,
		`INSERT INTO node_auto_network VALUES('inst-on','owner-1',1,1,'owner-1')`,
		`INSERT INTO node_suspensions VALUES('inst-sus')`,
		`CREATE TABLE IF NOT EXISTS instance_registrations(issuer TEXT, site_id TEXT, instance_id TEXT, owner_id TEXT, order_id TEXT, license_id TEXT, device_id TEXT, binding_revision INTEGER)`,
		`INSERT INTO instance_registrations VALUES('https://openwises.com','`+testSiteID+`','inst-new','owner-1','o','l','dev-1',1)`,
		`INSERT INTO instance_registrations VALUES('https://openwises.com','`+testSiteID+`','inst-on','owner-1','o','l','dev-1',1)`,
		`INSERT INTO instance_registrations VALUES('https://openwises.com','`+testSiteID+`','inst-off','owner-1','o','l','dev-1',1)`,
		`INSERT INTO instance_registrations VALUES('https://openwises.com','`+testSiteID+`','inst-sus','owner-1','o','l','dev-1',1)`,
		`INSERT INTO instance_registrations VALUES('https://openwises.com','`+testSiteID+`','inst-other','owner-2','o','l','dev-1',1)`,
		`INSERT INTO instance_registrations VALUES('https://openwises.com','`+testSiteID+`','inst-new2','owner-1','o','l','dev-1',1)`,
		store.SQL(`INSERT INTO desktop_devices VALUES('dev-1','https://openwises.com','`+testSiteID+`','`+identity.InstanceClientID+`','owner-1','owner-1','jkt-1','stamp','license:heartbeat',1,`+itoa(now+100000)+`,1,NULL)`),
	)
	policy := func(instanceID, device string) *identity.Row {
		t.Helper()
		var got *identity.Row
		if err := store.WithConn(func(c *identity.Conn) error {
			if err := c.BeginImmediate(); err != nil {
				return err
			}
			var err error
			got, err = reports.reportPolicy(c, store, instanceID, "owner-1", device, now)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return got
	}
	for _, id := range []string{"inst-new", "inst-on"} {
		if p := policy(id, "dev-1"); p == nil || p.Int("allowed") != 1 {
			t.Fatalf("%s: default networking not applied: %v", id, p)
		}
	}
	for _, id := range []string{"inst-off", "inst-sus"} {
		if p := policy(id, "dev-1"); p != nil {
			t.Fatalf("%s: consented against the owner's switch or a suspension: %v", id, p)
		}
	}
	// Registered to another owner: never consented for this one.
	if p := policy("inst-other", "dev-1"); p != nil {
		t.Fatalf("foreign registration consented: %v", p)
	}
	// An inactive/unknown device never gets a policy (and leaves no pending row).
	if p := policy("inst-new2", "dev-unknown"); p != nil {
		t.Fatalf("unknown device consented: %v", p)
	}
	var n int
	if err := db.QueryRow(`SELECT count(*) FROM instance_network_consent_pending WHERE instance_id='inst-new2'`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("pending row left: %d %v", n, err)
	}
}
