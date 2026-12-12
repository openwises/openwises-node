package nodealerts

import (
	"database/sql"
	"path/filepath"
	"testing"

	_ "modernc.org/sqlite"
)

// go-centre-81: a live device of an actively bound node within 3 days of
// its expiry (or expired) is an admin alert; revoked devices and nodes
// without an active binding are not.
func TestDeviceExpiring(t *testing.T) {
	db, err := sql.Open("sqlite", "file:"+filepath.Join(t.TempDir(), "d.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	now := int64(2_000_000_000)
	if len(deviceExpiring(db, now)) != 0 {
		t.Fatal("missing tables must read as none")
	}
	for _, q := range []string{
		`CREATE TABLE license_authority_bindings(instance_id TEXT,status TEXT)`,
		`CREATE TABLE instance_registrations(instance_id TEXT,device_id TEXT)`,
		`CREATE TABLE instance_identity_devices(id TEXT,expires_at INTEGER,revoked_at INTEGER)`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	add := func(iid, st, dev string, exp int64, revoked any) {
		for _, q := range [][]any{
			{`INSERT INTO license_authority_bindings VALUES(?,?)`, iid, st},
			{`INSERT INTO instance_registrations VALUES(?,?)`, iid, dev},
			{`INSERT INTO instance_identity_devices VALUES(?,?,?)`, dev, exp, revoked},
		} {
			if _, err := db.Exec(q[0].(string), q[1:]...); err != nil {
				t.Fatal(err)
			}
		}
	}
	add("lapsed", "active", "d1", now-60, nil)     // Hanoi #3
	add("soon", "active", "d2", now+2*86400, nil)  // 2 days
	add("fine", "active", "d3", now+10*86400, nil) // fine
	add("revoked", "active", "d4", now-60, now-10) // revoked
	add("stopped", "suspended", "d5", now-60, nil) // no active binding
	got := deviceExpiring(db, now)
	if len(got) != 2 || got["lapsed"].first != now-60 || got["soon"].code != "device" {
		t.Fatalf("%+v", got)
	}
	if a, ok := FromMap(map[string]any{"instance_id": "lapsed", "owner_email": "", "hostname": "", "last_heartbeat": int64(0), "kind": KindDeviceExpiring, "since": now, "detail": "device"}); !ok || a.Kind != KindDeviceExpiring {
		t.Fatal("wire alert refused")
	}
	if _, ok := FromMap(map[string]any{"instance_id": "lapsed", "owner_email": "", "hostname": "", "last_heartbeat": int64(0), "kind": KindDeviceExpiring, "since": now, "detail": "x"}); ok {
		t.Fatal("bad detail accepted")
	}
}
