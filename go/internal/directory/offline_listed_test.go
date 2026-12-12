package directory

import (
	"testing"
)

// -15a H: a withdrawn (deployed=0) node that is still bound stays on the
// public list as offline; a removed or unbound one disappears.
func TestWithdrawnBoundNodeStaysListed(t *testing.T) {
	now := int64(1_900_000_000)
	fa := newFakeAccounts(t, now)
	d, err := NewDirectory(fa)
	if err != nil {
		t.Fatal(err)
	}
	db := fa.DB()
	for _, q := range []string{
		`CREATE TABLE IF NOT EXISTS license_authority_bindings(instance_id TEXT PRIMARY KEY,owner_id TEXT,order_id TEXT,license_id TEXT,revision INTEGER,entitlement_end INTEGER,status TEXT)`,
		`CREATE TABLE IF NOT EXISTS node_removals(instance_id TEXT PRIMARY KEY,owner_id TEXT NOT NULL,requested INTEGER NOT NULL,purged INTEGER NOT NULL DEFAULT 0,attempts INTEGER NOT NULL DEFAULT 0)`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	sites := map[string]string{"inst-live": "s-live", "inst-sleep": "s-sleep", "inst-removed": "s-removed", "inst-unbound": "s-unbound", "inst-lapsed": "s-lapsed"}
	seedHeartbeats(t, fa, sites, map[string][]int64{"inst-live": {now - 60}, "inst-sleep": {now - 7200}})
	for inst, site := range sites {
		deployed := 0
		if inst == "inst-live" {
			deployed = 1
		}
		if _, err := db.Exec(`INSERT INTO partner_sites(id,owner,domain,country,city,city_en,plan,featured,enabled,deployed,updated) VALUES(?,?,?,?,?,?,?,0,1,?,?)`,
			site, "owner-uid", inst+".openwises.com", "VN", "Hà Nội", "Hanoi", "", deployed, now); err != nil {
			t.Fatal(err)
		}
		status, end := "active", now+86400
		switch inst {
		case "inst-unbound":
			status = "revoked"
		case "inst-lapsed":
			end = now - 1
		}
		if _, err := db.Exec(`INSERT INTO license_authority_bindings VALUES(?,?,?,?,1,?,?)`, inst, "owner-uid", "o", "l", end, status); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.Exec(`INSERT INTO node_removals(instance_id,owner_id,requested) VALUES('inst-removed','owner-uid',1)`); err != nil {
		t.Fatal(err)
	}
	rows, err := d.Public()
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, r := range rows {
		got[r.Domain] = true
	}
	if !got["inst-live.openwises.com"] || !got["inst-sleep.openwises.com"] || len(got) != 2 {
		t.Fatalf("listed %v", got)
	}
	live := d.Liveness()
	if l := live["inst-sleep.openwises.com"]; l.Online || l.LastSeen != now-7200 || l.Label(false) == "从未上线" {
		t.Fatalf("sleeping node liveness %+v", l)
	}
	// A plane without the licensing tables lists only deployed rows.
	if _, err := db.Exec(`DROP TABLE license_authority_bindings`); err != nil {
		t.Fatal(err)
	}
	rows, _ = d.Public()
	if len(rows) != 1 || rows[0].Domain != "inst-live.openwises.com" {
		t.Fatalf("without bindings: %v", rows)
	}
}
