package nodealerts

import (
	"database/sql"
	"testing"
)

// Same DDL as nodeconfig.WSStorageSchema node_ws_disk.
const wsDiskSchema = `CREATE TABLE IF NOT EXISTS node_ws_disk(instance_id TEXT PRIMARY KEY,total INTEGER NOT NULL,free INTEGER NOT NULL,nearly_full INTEGER NOT NULL,since INTEGER NOT NULL,updated INTEGER NOT NULL)`

func wsDisk(t *testing.T, db *sql.DB, iid string, full bool, free, since int64) {
	t.Helper()
	exec(t, db, wsDiskSchema)
	f := 0
	if full {
		f = 1
	}
	exec(t, db, `INSERT INTO node_ws_disk(instance_id,total,free,nearly_full,since,updated) VALUES(?,?,?,?,?,?)
 ON CONFLICT(instance_id) DO UPDATE SET free=excluded.free,nearly_full=excluded.nearly_full,since=excluded.since,updated=excluded.updated`, iid, int64(100)<<30, free, f, since, now)
}

func diskAlerts(t *testing.T, db *sql.DB, owner string) []Alert {
	t.Helper()
	all, err := Scan(db, now, owner)
	if err != nil {
		t.Fatal(err)
	}
	var out []Alert
	for _, a := range all {
		if a.Kind == KindDiskFull {
			out = append(out, a)
		}
	}
	return out
}

// go-centre-94: a nearly full workspace disk opens one admin alert for the
// episode (free/total in the detail), owners never see it, and it clears
// once the node reports space again. No table = no alert.
func TestDiskAlertOpensOnceClearsOnce(t *testing.T) {
	db := fixture(t)
	node(t, db, "inst-disk", "u1", now-60)
	if got := diskAlerts(t, db, ""); len(got) != 0 {
		t.Fatalf("no table: %+v", got)
	}
	wsDisk(t, db, "inst-disk", false, int64(50)<<30, now-600)
	if got := diskAlerts(t, db, ""); len(got) != 0 {
		t.Fatalf("not full: %+v", got)
	}
	wsDisk(t, db, "inst-disk", true, int64(1)<<30, now-300)
	for i := 0; i < 2; i++ {
		got := diskAlerts(t, db, "")
		if len(got) != 1 || got[0].Since != now-300 || got[0].Detail != "1073741824/107374182400" {
			t.Fatalf("open: %+v", got)
		}
		if _, ok := FromMap(ToMap(got[0])); !ok {
			t.Fatal("wire round trip")
		}
	}
	if got := diskAlerts(t, db, "u1"); len(got) != 0 {
		t.Fatalf("owner view: %+v", got)
	}
	wsDisk(t, db, "inst-disk", false, int64(30)<<30, now)
	if got := diskAlerts(t, db, ""); len(got) != 0 {
		t.Fatalf("cleared: %+v", got)
	}
	if free, total, ok := DiskDetail("1/2"); !ok || free != 1 || total != 2 {
		t.Fatal("detail parse")
	}
	if _, _, ok := DiskDetail("1/2 <b>"); ok {
		t.Fatal("bad detail accepted")
	}
}
