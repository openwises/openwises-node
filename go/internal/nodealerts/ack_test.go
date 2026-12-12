package nodealerts

import (
	"database/sql"
	"testing"
)

// c92: the administrator can acknowledge (hide) one alert episode; a new
// episode of the same kind (different since) shows again; every ack is
// audited.
func TestAckHidesEpisodeUntilNewOne(t *testing.T) {
	db := fixture(t)
	exec(t, db, `CREATE TABLE auth_audit(actor TEXT,action TEXT,at INTEGER)`)
	node(t, db, "inst-a", "u1", now-StaleAfter-10)
	m := Manager{DB: func() *sql.DB { return db }, Now: func() int64 { return now }}
	got, err := m.Perform("list", map[string]any{})
	if err != nil || got["total"].(int64) != 1 {
		t.Fatalf("before ack: %v %v", got, err)
	}
	a := got["alerts"].([]any)[0].(map[string]any)
	if _, err := m.PerformAs("ack", map[string]any{"instance_id": "x"}, "root"); err == nil {
		t.Fatal("ack without kind/since accepted")
	}
	r, err := m.PerformAs("ack", map[string]any{"instance_id": "inst-a", "kind": a["kind"], "since": a["since"]}, "root")
	if err != nil || r["state"] != "acked" {
		t.Fatalf("ack: %v %v", r, err)
	}
	if got, _ := m.Perform("count", map[string]any{}); got["count"].(int64) != 0 {
		t.Fatalf("acked alert still counted: %v", got)
	}
	var n int
	db.QueryRow(`SELECT COUNT(*) FROM auth_audit WHERE actor='admin-plane:root' AND action LIKE 'nodealert.ack:inst-a:%'`).Scan(&n)
	if n != 1 {
		t.Fatalf("audit rows %d", n)
	}
	// New episode: heartbeat came back then went stale again later.
	exec(t, db, `UPDATE instance_registrations SET last_issued_at=? WHERE instance_id='inst-a'`, now-StaleAfter-5)
	if got, _ := m.Perform("count", map[string]any{}); got["count"].(int64) != 1 {
		t.Fatalf("new episode hidden: %v", got)
	}
	if _, err := m.PerformAs("ack", map[string]any{"instance_id": "inst-a", "kind": a["kind"], "since": a["since"]}, ""); err == nil {
		t.Fatal("ack without actor accepted")
	}
}
