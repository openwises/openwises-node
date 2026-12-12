package nodealerts

import (
	"database/sql"
	"errors"
	"openwises/platform/internal/nodeplace"
	"path/filepath"
	"strings"
	"testing"

	"openwises/platform/internal/directory"
	"openwises/platform/internal/licensing"

	_ "modernc.org/sqlite"
)

const now = int64(2_000_000_000)

func fixture(t *testing.T) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+filepath.Join(t.TempDir(), "a.db")+"?_pragma=busy_timeout(10000)")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	stmts := append([]string{licensing.AuthoritySchema, licensing.EnrollmentSchema,
		`CREATE TABLE accounts(id TEXT PRIMARY KEY,email TEXT)`,
		`CREATE TABLE profiles(uid TEXT PRIMARY KEY,display_name TEXT NOT NULL DEFAULT '')`,
		`CREATE TABLE instance_identity_devices(id TEXT PRIMARY KEY,revoked_at INTEGER)`,
		`CREATE TABLE partner_sites(id TEXT PRIMARY KEY,domain TEXT)`,
		`CREATE TABLE instance_directory_links(instance_id TEXT PRIMARY KEY,site_id TEXT)`,
	}, Schema...)
	for _, s := range stmts {
		if _, err := db.Exec(s); err != nil {
			t.Fatalf("%s: %v", s, err)
		}
	}
	return db
}

func exec(t *testing.T, db *sql.DB, q string, args ...any) {
	t.Helper()
	if _, err := db.Exec(q, args...); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
}

// node binds iid to owner (active, licensed for 30 days) with one
// registration whose last heartbeat is last (0 = never).
func node(t *testing.T, db *sql.DB, iid, owner string, last int64) {
	t.Helper()
	exec(t, db, `INSERT OR IGNORE INTO accounts VALUES(?,?)`, owner, owner+"@example.com")
	exec(t, db, `INSERT INTO license_authority_bindings VALUES(?,?,?,?,1,?,'active')`, iid, owner, "ORD-"+iid, "LIC-"+iid, now+30*86400)
	var hb any
	if last > 0 {
		hb = last
	}
	exec(t, db, `INSERT INTO instance_registrations(issuer,site_id,instance_id,device_id,owner_id,order_id,license_id,binding_revision,sequence,last_issued_at,last_receipt_id) VALUES('iss','s',?,?,?,?,?,1,1,?,NULL)`,
		iid, "dev-"+iid, owner, "ORD-"+iid, "LIC-"+iid, hb)
	exec(t, db, `INSERT INTO instance_identity_devices VALUES(?,NULL)`, "dev-"+iid)
}

func kinds(alerts []Alert) map[string]string {
	out := map[string]string{}
	for _, a := range alerts {
		out[a.InstanceID] += a.Kind + ";"
	}
	return out
}

func TestStaleBoundary(t *testing.T) {
	db := fixture(t)
	node(t, db, "at-window", "u1", now-StaleAfter)     // exactly 15 min: still online
	node(t, db, "past-window", "u1", now-StaleAfter-1) // 15 min + 1 s: stale
	node(t, db, "never", "u1", 0)                      // never online: not stale
	node(t, db, "revoked-bind", "u2", now-3600)
	exec(t, db, `UPDATE license_authority_bindings SET status='revoked' WHERE instance_id='revoked-bind'`)
	node(t, db, "expired", "u2", now-3600)
	exec(t, db, `UPDATE license_authority_bindings SET entitlement_end=? WHERE instance_id='expired'`, now)
	node(t, db, "revoked-dev", "u2", now-3600)
	exec(t, db, `UPDATE instance_identity_devices SET revoked_at=1 WHERE id='dev-revoked-dev'`)
	exec(t, db, `INSERT INTO partner_sites VALUES(?,?)`, directory.SiteIDFor("past-window"), "edge.example.com")
	alerts, err := Scan(db, now, "")
	if err != nil {
		t.Fatal(err)
	}
	if got := kinds(alerts); len(got) != 1 || got["past-window"] != "stale;" {
		t.Fatalf("alerts: %v", got)
	}
	a := alerts[0]
	if a.OwnerEmail != "u1@example.com" || a.Hostname != "edge.example.com" || a.LastHeartbeat != now-StaleAfter-1 || a.Since != now-1 {
		t.Fatalf("alert: %+v", a)
	}
	// Owner filter.
	if mine, _ := Scan(db, now, "u2"); len(mine) != 0 {
		t.Fatalf("owner filter: %v", mine)
	}
	// No licensing tables: an error, not "no alerts".
	empty, _ := sql.Open("sqlite", "file:"+filepath.Join(t.TempDir(), "e.db"))
	defer empty.Close()
	if _, err := Scan(empty, now, ""); err == nil {
		t.Fatal("missing tables read as no alerts")
	}
}

func TestAuthFailingCounterAndReset(t *testing.T) {
	db := fixture(t)
	node(t, db, "n1", "u1", now-60)
	for i := int64(0); i < AuthFailThreshold-1; i++ {
		if err := RecordAuthFailure(db, "n1", "invalid_grant", now-30+i); err != nil {
			t.Fatal(err)
		}
	}
	if alerts, _ := Scan(db, now, ""); len(alerts) != 0 {
		t.Fatalf("below threshold: %v", alerts)
	}
	if err := RecordAuthFailure(db, "n1", "invalid_token", now-10); err != nil {
		t.Fatal(err)
	}
	alerts, _ := Scan(db, now, "u1")
	if len(alerts) != 1 || alerts[0].Kind != KindAuth || alerts[0].Detail != "invalid_token" || alerts[0].Since != now-30 {
		t.Fatalf("auth alert: %+v", alerts)
	}
	// A successful heartbeat after the failures clears the alert and
	// the next refusal starts a new count.
	exec(t, db, `UPDATE instance_registrations SET last_issued_at=? WHERE instance_id='n1'`, now-5)
	if alerts, _ := Scan(db, now, ""); len(alerts) != 0 {
		t.Fatalf("after recovery: %v", alerts)
	}
	if err := RecordAuthFailure(db, "n1", "invalid_grant", now); err != nil {
		t.Fatal(err)
	}
	var n, first int64
	db.QueryRow(`SELECT failures,first_at FROM instance_auth_failures WHERE instance_id='n1'`).Scan(&n, &first)
	if n != 1 || first != now {
		t.Fatalf("counter not reset: %d %d", n, first)
	}
	// Old failures (outside AuthWindow) restart the count too.
	exec(t, db, `UPDATE instance_auth_failures SET failures=50,last_at=? WHERE instance_id='n1'`, now-AuthWindow-1)
	RecordAuthFailure(db, "n1", "invalid_grant", now)
	db.QueryRow(`SELECT failures FROM instance_auth_failures WHERE instance_id='n1'`).Scan(&n)
	if n != 1 {
		t.Fatalf("stale counter kept: %d", n)
	}
	// Rotation op left ISSUED with no heartbeat since: auth alert.
	node(t, db, "n2", "u1", now-2*RotationStuckAfter)
	exec(t, db, `CREATE TABLE instance_rotation_ops(instance_id TEXT,state TEXT,first_reserved_at INTEGER)`)
	exec(t, db, `INSERT INTO instance_rotation_ops VALUES('n2','ISSUED',?)`, now-RotationStuckAfter-1)
	exec(t, db, `INSERT INTO instance_rotation_ops VALUES('n1','ISSUED',?)`, now-RotationStuckAfter-1) // n1 heartbeats since: fine
	got := kinds(mustScan(t, db))
	if !strings.Contains(got["n2"], "stale;") || !strings.Contains(got["n2"], "auth;") || got["n1"] != "" {
		t.Fatalf("rotation stuck: %v", got)
	}
}

func mustScan(t *testing.T, db *sql.DB) []Alert {
	t.Helper()
	a, err := Scan(db, now, "")
	if err != nil {
		t.Fatal(err)
	}
	return a
}

type outbox struct {
	sent []string
	fail bool
}

func (o *outbox) send(to, subject, body string) error {
	if o.fail {
		return errors.New("smtp down")
	}
	o.sent = append(o.sent, to+"|"+subject)
	return nil
}

func TestOneMailPerOutageAndRecoveryReset(t *testing.T) {
	db := fixture(t)
	node(t, db, "n1", "u1", now-MailAfter+1) // stale, but under 1 h
	box := &outbox{}
	pass := func(at int64, ready bool) int {
		t.Helper()
		n, err := MailPass(db, at, "https://openwises.com", ready, box.send)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	if pass(now, true) != 0 {
		t.Fatal("mailed before 1 hour")
	}
	// Mailer not configured: nothing sent, nothing recorded.
	if pass(now+60, false) != 0 || countRows(t, db) != 0 {
		t.Fatal("unconfigured mailer recorded a mail")
	}
	if pass(now+60, true) != 1 || len(box.sent) != 1 || !strings.HasPrefix(box.sent[0], "u1@example.com|OpenWises") {
		t.Fatalf("first mail: %v", box.sent)
	}
	for i := int64(1); i <= 3; i++ {
		if pass(now+60+i*300, true) != 0 {
			t.Fatal("second mail for the same outage")
		}
	}
	// Recovery: a newer heartbeat clears the record.
	exec(t, db, `UPDATE instance_registrations SET last_issued_at=? WHERE instance_id='n1'`, now+2000)
	pass(now+2010, true)
	if countRows(t, db) != 0 {
		t.Fatal("record kept after recovery")
	}
	// The next outage on another UTC day gets its own single mail (a
	// second outage on the same day is grouped: daily_test.go).
	next := now + 86400
	exec(t, db, `UPDATE instance_registrations SET last_issued_at=? WHERE instance_id='n1'`, next)
	if pass(next+MailAfter, true) != 1 || pass(next+MailAfter+300, true) != 0 || len(box.sent) != 2 {
		t.Fatalf("second outage: %v", box.sent)
	}
}

func countRows(t *testing.T, db *sql.DB) int64 {
	t.Helper()
	var n int64
	if err := db.QueryRow(`SELECT count(*) FROM node_alert_mail`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestMailBoundsAndRetries(t *testing.T) {
	db := fixture(t)
	for i := 0; i < MailPerPass+5; i++ {
		node(t, db, "n"+string(rune('a'+i)), "u"+string(rune('a'+i)), now-2*MailAfter)
	}
	node(t, db, "ancient", "old", now-MailMaxAge-1)
	box := &outbox{}
	if n, _ := MailPass(db, now, "https://openwises.com", true, box.send); n != MailPerPass {
		t.Fatalf("per-pass cap: %d", n)
	}
	if n, _ := MailPass(db, now, "https://openwises.com", true, box.send); n != 5 {
		t.Fatalf("remainder: %d", n)
	}
	for _, s := range box.sent {
		if strings.HasPrefix(s, "old@") {
			t.Fatal("outage older than MailMaxAge mailed")
		}
	}
	// Send failures: at most MailMaxAttempts attempts per outage.
	db2 := fixture(t)
	node(t, db2, "f1", "u1", now-2*MailAfter)
	box2 := &outbox{fail: true}
	for i := 0; i < 6; i++ {
		MailPass(db2, now+int64(i)*300, "https://openwises.com", true, box2.send)
	}
	var attempts int64
	var state string
	db2.QueryRow(`SELECT attempts,state FROM node_alert_mail WHERE instance_id='f1'`).Scan(&attempts, &state)
	if attempts != MailMaxAttempts || state != "failed" {
		t.Fatalf("retries: %d %s", attempts, state)
	}
	box2.fail = false
	if n, _ := MailPass(db2, now+3000, "https://openwises.com", true, box2.send); n != 0 {
		t.Fatal("retried past the attempt cap")
	}
}

func TestStaleMailText(t *testing.T) {
	a := Alert{InstanceID: "inst-1", Hostname: "edge.example.com", LastHeartbeat: now, NameZH: "河内 #12", NameEN: "Hanoi #12"}
	subject, body := StaleMail(a, "https://openwises.com")
	for _, want := range []string{"河内 #12", "Hanoi #12", "2033-05-18 03:33 UTC", "https://openwises.com/account#heartbeat", "OpenWises", "每天（UTC）最多一封", "at most one mail like this per node per day (UTC)"} {
		if !strings.Contains(subject+body, want) {
			t.Fatalf("mail missing %q:\n%s\n%s", want, subject, body)
		}
	}
	for _, bad := range []string{"edge.example.com", "inst-1", "today (UTC)."} {
		if strings.Contains(subject+body, bad) {
			t.Fatalf("mail carries %q:\n%s\n%s", bad, subject, body)
		}
	}
}

func TestManagerWire(t *testing.T) {
	db := fixture(t)
	node(t, db, "n1", "u1", now-3600)
	m := Manager{DB: func() *sql.DB { return db }, Now: func() int64 { return now }}
	if _, err := m.Perform("count", map[string]any{"x": 1}); err == nil {
		t.Fatal("payload accepted")
	}
	c, err := m.Perform("count", map[string]any{})
	if err != nil || c["count"] != int64(1) {
		t.Fatalf("count: %v %v", c, err)
	}
	l, err := m.Perform("list", map[string]any{})
	if err != nil || l["total"] != int64(1) {
		t.Fatalf("list: %v %v", l, err)
	}
	a, ok := FromMap(l["alerts"].([]any)[0].(map[string]any))
	if !ok || a.InstanceID != "n1" || a.Kind != KindStale || a.OwnerEmail != "u1@example.com" {
		t.Fatalf("wire: %+v %v", a, ok)
	}
	if _, err := m.Perform("drop", map[string]any{}); err == nil {
		t.Fatal("unknown op")
	}
}

// 2026-11-27: a 「测试节点」 is no admin attention item: the 节点告警 list
// and the 今天要处理 count leave it out; its owner still sees it.
func TestManagerLeavesOutTestNodes(t *testing.T) {
	db := fixture(t)
	node(t, db, "n1", "u1", now-3600)
	node(t, db, "n2", "u2", now-3600)
	for _, q := range append(append([]string{}, nodeplace.Schema...), `INSERT INTO node_test_flags(instance_id,actor,reason,updated) VALUES('n2','admin','lab',1)`) {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	m := Manager{DB: func() *sql.DB { return db }, Now: func() int64 { return now }}
	if c, err := m.Perform("count", map[string]any{}); err != nil || c["count"] != int64(1) {
		t.Fatalf("count: %v %v", c, err)
	}
	if owner, err := Scan(db, now, "u2"); err != nil || len(owner) != 1 {
		t.Fatalf("owner alerts: %v %v", owner, err)
	}
}
