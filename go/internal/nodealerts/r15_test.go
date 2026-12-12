package nodealerts

import (
	"database/sql"
	"errors"
	"regexp"
	"strings"
	"testing"

	"openwises/platform/internal/nodeconfig"
	"openwises/platform/internal/nodelocale"
)

// -15r: quiet new nodes, plain consent mail, node names, daily grouping.

const uuidNode = "0b3c9d2e-1f4a-4b6c-8d7e-9f0a1b2c3d4e"

func r15Fixture(t *testing.T) *sql.DB {
	t.Helper()
	db := fixture(t)
	for _, q := range append([]string{nodeconfig.NodeNumberSchema,
		`CREATE TABLE node_install_codes(code_hash TEXT PRIMARY KEY,owner_id TEXT NOT NULL,order_id TEXT NOT NULL,created INTEGER NOT NULL,expires INTEGER NOT NULL,used_at INTEGER,instance_id TEXT)`,
		`ALTER TABLE partner_sites ADD COLUMN city TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE partner_sites ADD COLUMN city_en TEXT NOT NULL DEFAULT ''`,
	}, nodelocale.Schema...) {
		exec(t, db, q)
	}
	return db
}

// refusedFor records consent refusals from first to at (every 4 min).
func refusedFor(t *testing.T, db *sql.DB, iid, code string, first, at int64) {
	t.Helper()
	for x := first; x <= at; x += 240 {
		if err := RecordReportRefusal(db, iid, code, x); err != nil {
			t.Fatal(err)
		}
	}
	if err := RecordReportRefusal(db, iid, code, at); err != nil {
		t.Fatal(err)
	}
}

// (a) A node bound under 2 h ago that waits for automatic networking
// raises no REPORTS alert and no mail; at 2 h it does. Other refusal
// codes are never quiet.
func TestNewNodeConsentQuiet(t *testing.T) {
	db := r15Fixture(t)
	bound := now - 3600
	node(t, db, "fresh", "u1", now-30)
	exec(t, db, `INSERT INTO node_install_codes VALUES('h1','u1','o',?,?,?,'fresh')`, bound-60, bound+3600, bound)
	exec(t, db, `INSERT INTO node_install_codes VALUES('h2','u1','o',?,?,?,'fresh')`, now-120, now+3600, now-60) // a reinstall: the first use counts
	refusedFor(t, db, "fresh", CodeConsentRequired, bound+60, now-20)
	if got := BoundAt(db, "fresh"); got != bound {
		t.Fatalf("bound at %d, want %d", got, bound)
	}
	if alerts, _ := Scan(db, now, ""); len(alerts) != 0 {
		t.Fatalf("new node alerted: %v", kinds(alerts))
	}
	var mails []string
	send := func(to, subject, body string) error { mails = append(mails, subject); return nil }
	if n, err := MailPass(db, now, "https://openwises.com", true, send); err != nil || n != 0 {
		t.Fatalf("new node mailed: %d %v", n, err)
	}
	// Bound by number only (no install code): quiet as well.
	node(t, db, "manual", "u1", now-30)
	exec(t, db, `INSERT INTO node_numbers VALUES('manual',5,?)`, now-600)
	refusedFor(t, db, "manual", CodeConsentRequired, now-ReportRefusedAfter-300, now-20)
	// Another code on a new node is a real fault: raised at once.
	node(t, db, "fresh-bad", "u1", now-30)
	exec(t, db, `INSERT INTO node_install_codes VALUES('h3','u1','o',?,?,?,'fresh-bad')`, bound-60, bound+3600, bound)
	refusedFor(t, db, "fresh-bad", "binding_mismatch", bound+60, now-20)
	// An old node (bound a day ago) is not quiet.
	node(t, db, "old", "u1", now-30)
	exec(t, db, `INSERT INTO node_install_codes VALUES('h4','u1','o',?,?,?,'old')`, now-86400, now, now-86400)
	refusedFor(t, db, "old", CodeConsentRequired, now-ReportRefusedAfter-300, now-20)
	got := kinds(mustScan(t, db))
	if got["fresh"] != "" || got["manual"] != "" || got["fresh-bad"] != KindReports+";" || got["old"] != KindReports+";" {
		t.Fatalf("alerts: %v", got)
	}
	// Two hours after binding the alert and its mail come.
	later := bound + NewNodeQuiet
	exec(t, db, `UPDATE instance_registrations SET last_issued_at=? WHERE instance_id='fresh'`, later-30)
	refusedFor(t, db, "fresh", CodeConsentRequired, now, later-10)
	alerts, err := Scan(db, later, "")
	if err != nil || kinds(alerts)["fresh"] != KindReports+";" {
		t.Fatalf("after 2 h: %v %v", kinds(alerts), err)
	}
}

// (a) The quiet period also keeps the CHAIN alert from standing in for
// the suppressed one.
func TestNewNodeQuietNoChainInstead(t *testing.T) {
	db, rig := chainFixture(t)
	for _, q := range []string{
		`CREATE TABLE node_install_codes(code_hash TEXT PRIMARY KEY,owner_id TEXT NOT NULL,order_id TEXT NOT NULL,created INTEGER NOT NULL,expires INTEGER NOT NULL,used_at INTEGER,instance_id TEXT)`,
	} {
		exec(t, db, q)
	}
	chainNode(t, db, rig, "c1", now)
	exec(t, db, `INSERT INTO node_install_codes VALUES('h','u1','o',?,?,?,'c1')`, now-1800, now, now-1700)
	exec(t, db, `UPDATE instance_network_queue SET seen_at=? WHERE instance_id='c1'`, now-ChainReportWindow-1)
	start := now
	for at := start; at <= start+900; at += 300 {
		exec(t, db, `UPDATE instance_registrations SET last_issued_at=? WHERE instance_id='c1'`, at-30)
		if _, err := ChainPass(db, at, rig.probes()); err != nil {
			t.Fatal(err)
		}
	}
	refusedFor(t, db, "c1", CodeConsentRequired, start-ReportRefusedAfter-60, start+880)
	if alerts, _ := Scan(db, start+900, ""); len(alerts) != 0 {
		t.Fatalf("quiet node alerted: %v", kinds(alerts))
	}
}

var cjkLine = regexp.MustCompile(`\p{Han}`)

// (b) The consent mail: plain words, exactly one link, no instance id
// (outside that link), refusal code or hostname.
func TestConsentMailPlainWords(t *testing.T) {
	db := r15Fixture(t)
	node(t, db, uuidNode, "u1", now-30)
	exec(t, db, `INSERT INTO partner_sites(id,domain,city,city_en) VALUES('s','ows1234.nodes.example.com','河内','Hanoi')`)
	exec(t, db, `INSERT INTO instance_directory_links VALUES(?,'s')`, uuidNode)
	exec(t, db, `INSERT INTO node_numbers VALUES(?,7,?)`, uuidNode, now-86400)
	refusedFor(t, db, uuidNode, CodeConsentRequired, now-ReportRefusedAfter-300, now-20)
	var subject, body string
	send := func(_, s, b string) error { subject, body = s, b; return nil }
	if n, err := MailPass(db, now, "https://openwises.com", true, send); err != nil || n != 1 {
		t.Fatalf("mail: %d %v", n, err)
	}
	link := "https://openwises.com/instances/v1/onboarding/network?instance_id=" + uuidNode
	for _, want := range []string{"节点 河内 #7 还没开启自动接入，开启后才会上线。", "Node Hanoi #7 has not turned on automatic networking yet.", "开启 / Turn it on → " + link} {
		if !strings.Contains(body, want) {
			t.Fatalf("body lacks %q:\n%s", want, body)
		}
	}
	if !strings.Contains(subject, "河内 #7") || !strings.Contains(subject, "Hanoi #7") {
		t.Fatalf("subject %q", subject)
	}
	if strings.Count(body, "https://") != 1 || strings.Count(body, uuidNode) != 1 {
		t.Fatalf("not exactly one link:\n%s", body)
	}
	for _, bad := range []string{CodeConsentRequired, "ows1234", "instance ", "实例"} {
		if strings.Contains(subject+body, bad) {
			t.Fatalf("mail carries %q:\n%s\n%s", bad, subject, body)
		}
	}
	if strings.Contains(subject, uuidNode) {
		t.Fatal("subject carries the instance id")
	}
	// The translated form (only lines without Chinese, portal
	// mail_i18n.go) keeps the one link too.
	links := 0
	for _, line := range strings.Split(body, "\n") {
		keep := line
		if cjkLine.MatchString(line) {
			keep = ""
			for _, part := range strings.Split(line, " / ") {
				if !cjkLine.MatchString(part) {
					keep += part
				}
			}
		}
		links += strings.Count(keep, "https://")
	}
	if links != 1 {
		t.Fatalf("translated form has %d links", links)
	}
	// The admin view keeps the technical detail on the alert.
	alerts := mustScan(t, db)
	if len(alerts) != 1 || alerts[0].Detail != CodeConsentRequired || alerts[0].InstanceID != uuidNode {
		t.Fatalf("admin alert %+v", alerts)
	}
}

// (c) Names: city + number, else 未命名 #N; never a UUID or hostname.
func TestNodeNames(t *testing.T) {
	db := r15Fixture(t)
	exec(t, db, `INSERT INTO partner_sites(id,domain,city,city_en) VALUES('a','a.example.com','河内','Hanoi'),('b','b.example.com','胡志明市',''),('c','c.example.com','Paris',''),('d','d.example.com','','')`)
	exec(t, db, `INSERT INTO node_locale_hints VALUES('tz-node','Asia/Bangkok','','agent',1)`)
	exec(t, db, `INSERT INTO node_numbers VALUES('x',1,1)`)
	cases := []struct{ iid, host, zh, en string }{
		{"na", "a.example.com", "河内 #2", "Hanoi #2"},
		{"nb", "b.example.com", "胡志明市 #3", "Unnamed #3"}, // no English city: no Chinese in the English name
		{"nc", "c.example.com", "Paris #4", "Paris #4"},
		{"tz-node", "d.example.com", "曼谷 #5", "Bangkok #5"}, // provisional city from the time zone
		{uuidNode, "", "未命名 #6", "Unnamed #6"},
		{"na", "a.example.com", "河内 #2", "Hanoi #2"}, // the number is stable
	}
	for _, c := range cases {
		zh, en := NodeName(db, c.iid, c.host, now)
		if zh != c.zh || en != c.en {
			t.Fatalf("%s: %q / %q, want %q / %q", c.iid, zh, en, c.zh, c.en)
		}
	}
	// Without the numbers table: plain 未命名 / Unnamed.
	if zh, en := NodeName(fixture(t), uuidNode, "", now); zh != "未命名" || en != "Unnamed" {
		t.Fatalf("no numbers: %q %q", zh, en)
	}
	// Bad stored cities are never used.
	exec(t, db, `UPDATE partner_sites SET city=?,city_en=? WHERE id='a'`, "x\ny", "a / b")
	if zh, en := NodeName(db, "na", "a.example.com", now); zh != "未命名 #2" || en != "Unnamed #2" {
		t.Fatalf("bad city: %q %q", zh, en)
	}
	// Every mail subject uses the name.
	exec(t, db, `UPDATE partner_sites SET city='河内',city_en='Hanoi' WHERE id='a'`)
	for _, mail := range []func(Alert, string) (string, string){StaleMail, ReportsRefusedMail, ChainMail} {
		for _, detail := range []string{CodeConsentRequired, "report_replay", LinkProof} {
			a := Alert{InstanceID: uuidNode, Hostname: "a.example.com", Detail: detail, Since: now, LastHeartbeat: now}
			a.NameZH, a.NameEN = NodeName(db, "na", a.Hostname, now)
			subject, body := mail(a, "https://openwises.com")
			if !strings.Contains(subject, "河内 #2") || !strings.Contains(subject, "Hanoi #2") ||
				strings.Contains(subject, uuidNode) || strings.Contains(subject+body, "a.example.com") {
				t.Fatalf("subject %q\n%s", subject, body)
			}
			if !strings.HasPrefix(subject, "OpenWises：") || !strings.Contains(subject, " / OpenWises: ") || cjkLine.MatchString(strings.SplitN(subject, " / ", 2)[1]) {
				t.Fatalf("subject not zh / en: %q", subject)
			}
		}
	}
}

// (d) Repeats are grouped per node, kind and UTC day, with the count.
func TestDailyGrouping(t *testing.T) {
	db := r15Fixture(t)
	exec(t, db, `INSERT INTO node_numbers VALUES('n1',3,1)`)
	// Day boundary: midnight UTC after `now`.
	midnight := (now/86400 + 1) * 86400
	if Day(midnight-1) == Day(midnight) || Day(midnight) != "2033-05-19" {
		t.Fatalf("day boundary %s %s", Day(midnight-1), Day(midnight))
	}
	t0 := midnight - 86400 + 3600 // 01:00 UTC
	node(t, db, "n1", "u1", t0)
	var mails []string
	fail := false
	send := func(_, subject, body string) error {
		if fail {
			return errors.New("smtp down")
		}
		mails = append(mails, subject+"\n"+body)
		return nil
	}
	pass := func(at int64) int {
		t.Helper()
		n, err := MailPass(db, at, "https://openwises.com", true, send)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	beat := func(at int64) {
		exec(t, db, `UPDATE instance_registrations SET last_issued_at=? WHERE instance_id='n1'`, at)
	}
	// A short outage (alert raised, recovered before the 1 h mail).
	pass(t0 + StaleAfter + 300)
	beat(t0 + 1800)
	pass(t0 + 1810)
	// A second outage reaches 1 h: one mail, counting both.
	t1 := t0 + 1800
	pass(t1 + StaleAfter + 300)
	if n := pass(t1 + MailAfter + 60); n != 1 {
		t.Fatalf("first mail: %d", n)
	}
	if !strings.Contains(mails[0], "今天（UTC）已出现 2 次。") || !strings.Contains(mails[0], "This happened 2 times today (UTC).") ||
		!strings.Contains(mails[0], "未命名 #3") {
		t.Fatalf("count line:\n%s", mails[0])
	}
	// A third outage the same day: no mail, grouped for good.
	t2 := t1 + MailAfter + 600
	beat(t2)
	pass(t2 + 10)
	if n := pass(t2 + MailAfter + 60); n != 0 {
		t.Fatalf("second mail the same day: %d", n)
	}
	var state string
	db.QueryRow(`SELECT state FROM node_alert_mail WHERE instance_id='n1'`).Scan(&state)
	if state != "grouped" {
		t.Fatalf("claim state %q", state)
	}
	var occ int64
	db.QueryRow(`SELECT occurrences FROM node_alert_daily WHERE instance_id='n1' AND kind=? AND day=?`, KindStale, Day(t2)).Scan(&occ)
	if occ != 3 {
		t.Fatalf("occurrences %d", occ)
	}
	// The grouped outage runs past midnight: still never mailed.
	if n := pass(midnight + 600); n != 0 {
		t.Fatalf("grouped outage mailed the next day: %d", n)
	}
	// A new outage the next day: its own mail, the first of that day
	// (no count line: the continuing outage counted once today, this is
	// the second).
	t3 := midnight + 1200
	beat(t3)
	pass(t3 + 10)
	fail = true
	if n := pass(t3 + MailAfter + 60); n != 0 {
		t.Fatal("failed send counted")
	}
	fail = false // the failed send gave the day slot back: retried
	if n := pass(t3 + MailAfter + 360); n != 1 || len(mails) != 2 {
		t.Fatalf("next day: %d %d", n, len(mails))
	}
	if !strings.Contains(mails[1], "This happened 2 times today (UTC).") {
		t.Fatalf("next day count:\n%s", mails[1])
	}
	// Kinds are counted apart: a chain/reports alert the same day would
	// have its own slot.
	ok, _, err := takeDaySlot(db, Alert{InstanceID: "n1", Kind: KindReports, Since: t3}, t3+MailAfter+400)
	if err != nil || !ok {
		t.Fatalf("other kind slot: %v %v", ok, err)
	}
	// Old day rows are pruned.
	pass(midnight + DailyKeepDays*86400 + 10)
	var left int
	db.QueryRow(`SELECT count(*) FROM node_alert_daily WHERE day=?`, Day(t0)).Scan(&left)
	if left != 0 {
		t.Fatal("old day rows kept")
	}
}

// (d) A crash after the claim (state 'sending') still never sends twice.
func TestDailyCrashNeverTwice(t *testing.T) {
	db := r15Fixture(t)
	node(t, db, "n1", "u1", now-2*MailAfter)
	sent := 0
	crash := func(string, string, string) error { sent++; panic("crash after send") }
	func() {
		defer func() { _ = recover() }()
		MailPass(db, now, "https://openwises.com", true, crash)
	}()
	ok := func(string, string, string) error { sent++; return nil }
	for i := int64(1); i <= 3; i++ {
		MailPass(db, now+i*300, "https://openwises.com", true, ok)
	}
	if sent != 1 {
		t.Fatalf("sent %d times", sent)
	}
}

func TestDayCountLine(t *testing.T) {
	if zh, en := dayCount(1); zh != "" || en != "" {
		t.Fatal("count line on the first occurrence")
	}
	if zh, en := dayCount(4); zh != "今天（UTC）已出现 4 次。\n" || en != "This happened 4 times today (UTC).\n" {
		t.Fatalf("%q %q", zh, en)
	}
}
