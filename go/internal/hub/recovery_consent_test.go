package hub

import (
	"testing"

	"openwises/platform/internal/identity"
)

// Hanoi pilot outage 2026-11-11: an owner-confirmed recovery replaced
// the registration device but left the network policy on the revoked
// one, so every later report was refused network_consent_required.
func TestCarryNetworkConsentAfterRecovery(t *testing.T) {
	db, dsn := openTestDBPath(t)
	const now = int64(1794160000)
	store := newTestStore(t, dsn, now)
	reports := &NetworkReports{Service: &fakeService{store: store}, A: &fakeAccounts{db: db, now: now}, Enabled: true}
	if err := reports.Initialize(); err != nil {
		t.Fatal(err)
	}
	execAll(t, db,
		`INSERT INTO instance_network_policy VALUES('inst-a','owner','dev-old',1,100)`,
		`INSERT INTO instance_network_policy VALUES('inst-b','owner','dev-old',0,100)`,
		`INSERT INTO instance_network_policy VALUES('inst-c','other','dev-old',1,100)`,
		`INSERT INTO instance_network_policy VALUES('inst-d','owner','dev-x',1,100)`,
		`INSERT INTO instance_network_policy VALUES('inst-e','owner','dev-old',1,`+itoa(now+60)+`)`,
		`INSERT INTO instance_network_queue(instance_id,owner_id,device_id,sequence,seen_at,payload,digest,published_sequence,next_at,published_digest)
		 VALUES('inst-a','owner','dev-old',7,100,'[]','d',7,999,'d')`,
	)
	carry := func(instanceID string) bool {
		t.Helper()
		var got bool
		if err := store.WithConn(func(c *identity.Conn) error {
			if err := c.BeginImmediate(); err != nil {
				return err
			}
			var err error
			got, err = carryNetworkConsent(c, instanceID, "owner", "dev-old", "dev-new", now)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return got
	}
	want := map[string]bool{"inst-a": true, "inst-b": false, "inst-c": false, "inst-d": false, "inst-e": false}
	for _, id := range []string{"inst-a", "inst-b", "inst-c", "inst-d", "inst-e"} {
		if got := carry(id); got != want[id] {
			t.Fatalf("%s carried=%v want %v", id, got, want[id])
		}
	}
	var device string
	var updated int64
	if err := db.QueryRow(`SELECT device_id,updated_at FROM instance_network_policy WHERE instance_id='inst-a'`).Scan(&device, &updated); err != nil {
		t.Fatal(err)
	}
	if device != "dev-new" || updated != now {
		t.Fatalf("inst-a policy = %s/%d", device, updated)
	}
	for _, id := range []string{"inst-b", "inst-c", "inst-e"} {
		if err := db.QueryRow(`SELECT device_id FROM instance_network_policy WHERE instance_id=?`, id).Scan(&device); err != nil {
			t.Fatal(err)
		}
		if device != "dev-old" {
			t.Fatalf("%s policy moved to %s", id, device)
		}
	}
	var pubSeq, nextAt int64
	var pubDigest string
	if err := db.QueryRow(`SELECT published_sequence,next_at,published_digest FROM instance_network_queue WHERE instance_id='inst-a'`).Scan(&pubSeq, &nextAt, &pubDigest); err != nil {
		t.Fatal(err)
	}
	if pubSeq != 0 || nextAt != 0 || pubDigest != "" {
		t.Fatalf("queue not reset: %d %d %q", pubSeq, nextAt, pubDigest)
	}
	// Same device (no replacement) is a no-op.
	if err := store.WithConn(func(c *identity.Conn) error {
		got, err := carryNetworkConsent(c, "inst-a", "owner", "dev-new", "dev-new", now)
		if got {
			t.Fatal("same-device carry reported a change")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

// A store without the network-reports schema recovers unchanged.
func TestCarryNetworkConsentWithoutSchema(t *testing.T) {
	_, dsn := openTestDBPath(t)
	store := newTestStore(t, dsn, 1794160000)
	if err := store.WithConn(func(c *identity.Conn) error {
		got, err := carryNetworkConsent(c, "inst-a", "owner", "dev-old", "dev-new", 1794160000)
		if got {
			t.Fatal("carried without schema")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}
