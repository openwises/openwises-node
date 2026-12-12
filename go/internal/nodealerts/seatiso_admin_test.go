package nodealerts

import (
	"database/sql"
	"strings"
	"testing"

	"openwises/platform/internal/nodeplace"
)

// Same DDL as nodeconfig.SeatIsoSchema (that package is not imported here).
const seatIsoSchema = `CREATE TABLE IF NOT EXISTS node_seat_iso(instance_id TEXT PRIMARY KEY,result TEXT NOT NULL,codes TEXT NOT NULL DEFAULT '',since INTEGER NOT NULL DEFAULT 0,updated INTEGER NOT NULL)`

func seatIso(t *testing.T, db *sql.DB, iid, result, codes string, since int64) {
	t.Helper()
	exec(t, db, seatIsoSchema)
	exec(t, db, `INSERT INTO node_seat_iso(instance_id,result,codes,since,updated) VALUES(?,?,?,?,?)
 ON CONFLICT(instance_id) DO UPDATE SET result=excluded.result,codes=excluded.codes,since=excluded.since,updated=excluded.updated`, iid, result, codes, since, now)
}

func seatIsoAlerts(t *testing.T, db *sql.DB) []Alert {
	t.Helper()
	all, err := Scan(db, now, "")
	if err != nil {
		t.Fatal(err)
	}
	var out []Alert
	for _, a := range all {
		if a.Kind == KindSeatIso {
			out = append(out, a)
		}
	}
	return out
}

// Degraded raises one admin alert and one admin mail per episode; ok
// clears it; an ok→degraded regression is a new episode; owners never
// see it; test nodes are left out of the list, the count and the mail.
func TestSeatIsoAlertEpisodes(t *testing.T) {
	db := fixture(t)
	node(t, db, "inst-iso", "u1", now-60)
	node(t, db, "inst-ok", "u1", now-60)
	node(t, db, "inst-old", "u1", now-60)
	seatIso(t, db, "inst-iso", "degraded", "read_node,firewall_off", now-1200)
	seatIso(t, db, "inst-ok", "ok", "", 0)
	got := seatIsoAlerts(t, db)
	if len(got) != 1 || got[0].InstanceID != "inst-iso" || got[0].Detail != "read_node,firewall_off" || got[0].Since != now-1200 {
		t.Fatalf("seat iso alerts = %+v", got)
	}
	if owner, err := Scan(db, now, "u1"); err != nil || len(owner) != 0 {
		t.Fatalf("owner view: %+v %v", owner, err)
	}
	box := &adminBox{}
	recipients := []string{"ops@example.com"}
	n, err := SeatIsoMailPass(db, now, "https://admin.example.com", recipients, box.send)
	if err != nil || n != 1 || len(box.sent) != 1 {
		t.Fatalf("first pass = %d, %v, mails %d", n, err, len(box.sent))
	}
	if m := box.sent[0]; !strings.Contains(m.subject, "席位隔离部分降级") || !strings.Contains(m.body, "read_node,firewall_off") ||
		!strings.Contains(m.body, "https://admin.example.com/admin/nodes/detail?instance_id=inst-iso") || strings.Contains(m.body, "inst-iso.") {
		t.Fatalf("mail = %+v", m)
	}
	// Further reports of the same episode (codes may change): no repeat.
	for i := 0; i < 3; i++ {
		seatIso(t, db, "inst-iso", "degraded", "read_node", now-1200)
		if n, err := SeatIsoMailPass(db, now+int64(i), "https://admin.example.com", recipients, box.send); err != nil || n != 0 {
			t.Fatalf("repeat pass %d = %d, %v", i, n, err)
		}
		if len(seatIsoAlerts(t, db)) != 1 {
			t.Fatal("one alert per episode")
		}
	}
	// ok again: the alert clears and the mail record re-arms.
	seatIso(t, db, "inst-iso", "ok", "", 0)
	if got := seatIsoAlerts(t, db); len(got) != 0 {
		t.Fatalf("not cleared: %+v", got)
	}
	if _, err := SeatIsoMailPass(db, now, "https://admin.example.com", recipients, box.send); err != nil {
		t.Fatal(err)
	}
	var left int64
	if err := db.QueryRow(`SELECT COUNT(*) FROM node_alert_seatiso_mail`).Scan(&left); err != nil || left != 0 {
		t.Fatalf("mail record not re-armed: %d %v", left, err)
	}
	// Regression ok→degraded: a new episode, a new alert and one new mail.
	seatIso(t, db, "inst-iso", "degraded", "proc_visible", now-60)
	if got := seatIsoAlerts(t, db); len(got) != 1 || got[0].Since != now-60 || got[0].Detail != "proc_visible" {
		t.Fatalf("regression alert = %+v", got)
	}
	if n, err := SeatIsoMailPass(db, now, "https://admin.example.com", recipients, box.send); err != nil || n != 1 || len(box.sent) != 2 {
		t.Fatalf("regression pass = %d, %v, mails %d", n, err, len(box.sent))
	}
	if n, _ := SeatIsoMailPass(db, now+60, "https://admin.example.com", recipients, box.send); n != 0 {
		t.Fatal("regression mailed twice")
	}
	// Test node: no admin alert, no count, no mail.
	node(t, db, "inst-test", "u2", now-60)
	seatIso(t, db, "inst-test", "degraded", "dmesg", now-300)
	for _, q := range append(append([]string{}, nodeplace.Schema...), `INSERT INTO node_test_flags(instance_id,actor,reason,updated) VALUES('inst-test','admin','lab',1)`) {
		exec(t, db, q)
	}
	m := Manager{DB: func() *sql.DB { return db }, Now: func() int64 { return now }}
	c, err := m.Perform("count", map[string]any{})
	if err != nil || c["count"] != int64(1) {
		t.Fatalf("count with a test node: %v %v", c, err)
	}
	list, err := m.Perform("list", map[string]any{})
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range list["alerts"].([]any) {
		a, ok := FromMap(raw.(map[string]any))
		if !ok || a.InstanceID == "inst-test" {
			t.Fatalf("list row %v ok=%v", raw, ok)
		}
	}
	if n, err := SeatIsoMailPass(db, now, "https://admin.example.com", recipients, box.send); err != nil || n != 0 {
		t.Fatalf("test node mailed: %d %v", n, err)
	}
}

// Without the node_seat_iso table (centre before nodeconfig migrated)
// nothing alerts and the mail pass is a no-op.
func TestSeatIsoNoTable(t *testing.T) {
	db := fixture(t)
	node(t, db, "inst-a", "u1", now-60)
	if got := seatIsoAlerts(t, db); len(got) != 0 {
		t.Fatalf("alerts %+v", got)
	}
	box := &adminBox{}
	if n, err := SeatIsoMailPass(db, now, "https://admin.example.com", []string{"ops@example.com"}, box.send); err != nil || n != 0 {
		t.Fatalf("pass %d %v", n, err)
	}
}

func TestSeatIsoWireForm(t *testing.T) {
	a := Alert{InstanceID: "inst-a", Kind: KindSeatIso, Since: now, Detail: "read_node,hidepid_off"}
	back, ok := FromMap(ToMap(a))
	if !ok || back.Kind != KindSeatIso || back.Detail != a.Detail {
		t.Fatalf("round trip %+v %v", back, ok)
	}
	for _, bad := range []string{"Read_node", "a,,b", "a b", strings.Repeat("x", 41)} {
		a.Detail = bad
		if _, ok := FromMap(ToMap(a)); ok {
			t.Fatalf("accepted detail %q", bad)
		}
	}
	a.Detail = ""
	if _, ok := FromMap(ToMap(a)); !ok {
		t.Fatal("empty detail refused")
	}
}
