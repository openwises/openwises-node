package nodealerts

import (
	"database/sql"
	"path/filepath"
	"testing"

	_ "modernc.org/sqlite"
)

// 2026-12-04: an active binding within 3 days of its end is an admin
// alert; "orphan" when its license row is missing; nothing otherwise.
func TestLicenseEnding(t *testing.T) {
	db, err := sql.Open("sqlite", "file:"+filepath.Join(t.TempDir(), "l.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	now := int64(2_000_000_000)
	if len(licenseEnding(db, now)) != 0 {
		t.Fatal("missing tables must read as none")
	}
	for _, q := range []string{
		`CREATE TABLE central_order_licenses(license_id TEXT)`,
		`CREATE TABLE license_authority_bindings(instance_id TEXT,license_id TEXT,status TEXT,entitlement_end INTEGER)`,
		`INSERT INTO central_order_licenses VALUES('lic')`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	add := func(iid, lic, st string, end int64) {
		if _, err := db.Exec(`INSERT INTO license_authority_bindings VALUES(?,?,?,?)`, iid, lic, st, end); err != nil {
			t.Fatal(err)
		}
	}
	add("pilot", "gone", "active", now-60)         // lapsed orphan
	add("soon", "lic", "active", now+2*86400)      // ends in 2 days
	add("fine", "lic", "active", now+10*86400)     // fine
	add("stopped", "gone", "suspended", now-86400) // not active
	got := licenseEnding(db, now)
	if len(got) != 2 || got["pilot"].code != "orphan" || got["soon"].code != "license" || got["pilot"].first != now-60 {
		t.Fatalf("%+v", got)
	}
	if a, ok := FromMap(map[string]any{"instance_id": "pilot", "owner_email": "", "hostname": "", "last_heartbeat": int64(0), "kind": KindLicenseEnding, "since": now, "detail": "orphan"}); !ok || a.Kind != KindLicenseEnding {
		t.Fatal("wire alert refused")
	}
}
