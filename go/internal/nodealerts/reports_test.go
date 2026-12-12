package nodealerts

import (
	"errors"
	"strings"
	"testing"
)

// 2026-11-11 Hanoi: heartbeats accepted, network reports refused with
// network_consent_required for hours with no alert.
func TestReportsRefusedAlert(t *testing.T) {
	db := fixture(t)
	node(t, db, "n1", "u1", now-60)
	node(t, db, "stale", "u1", now-StaleAfter-60)
	exec(t, db, `INSERT INTO partner_sites VALUES(?,?)`, "site-n1", "n1.example.com")
	exec(t, db, `INSERT INTO instance_directory_links VALUES('n1','site-n1')`)

	// Refused for 29 min: no alert yet.
	start := now - ReportRefusedAfter + 60
	for at := start; at <= now; at += 240 {
		if err := RecordReportRefusal(db, "n1", "network_consent_required", at); err != nil {
			t.Fatal(err)
		}
	}
	if alerts, _ := Scan(db, now, ""); kinds(alerts)["n1"] != "" {
		t.Fatalf("before 30 min: %v", kinds(alerts))
	}
	// Past 30 min: alert names the code; Since = first refusal.
	later := now + 120
	exec(t, db, `UPDATE instance_registrations SET last_issued_at=? WHERE instance_id='n1'`, later-30)
	if err := RecordReportRefusal(db, "n1", "network_consent_required", later); err != nil {
		t.Fatal(err)
	}
	alerts, err := Scan(db, later, "u1")
	if err != nil {
		t.Fatal(err)
	}
	if len(alerts) != 2 || kinds(alerts)["n1"] != KindReports+";" {
		t.Fatalf("alerts: %v", kinds(alerts))
	}
	var a Alert
	for _, x := range alerts {
		if x.Kind == KindReports {
			a = x
		}
	}
	if a.Detail != "network_consent_required" || a.Since != start || a.Hostname != "n1.example.com" {
		t.Fatalf("reports alert: %+v", a)
	}
	// Wire form round-trips with the new kind.
	if back, ok := FromMap(ToMap(a)); !ok || back.Kind != KindReports || back.Detail != a.Detail {
		t.Fatalf("wire: %+v %v", back, ok)
	}
	// A stale node gets the stale alert only, never the reports one.
	if err := RecordReportRefusal(db, "stale", "network_consent_required", later-ReportRefusedAfter-60); err != nil {
		t.Fatal(err)
	}
	RecordReportRefusal(db, "stale", "network_consent_required", later)
	if got := kinds(alerts); got["stale"] != KindStale+";" {
		t.Fatalf("stale node: %v", got)
	}
	if all, _ := Scan(db, later, ""); kinds(all)["stale"] != KindStale+";" {
		t.Fatalf("stale node with refusals: %v", kinds(all))
	}

	// An accepted report clears it.
	if err := ClearReportRefusal(db, "n1"); err != nil {
		t.Fatal(err)
	}
	if all, _ := Scan(db, later, ""); kinds(all)["n1"] != "" {
		t.Fatalf("after accepted report: %v", kinds(all))
	}
	// Bad codes are never stored.
	RecordReportRefusal(db, "n1", "Not A Code <x>", later)
	var n int
	db.QueryRow(`SELECT COUNT(*) FROM instance_network_refusals WHERE instance_id='n1'`).Scan(&n)
	if n != 0 {
		t.Fatal("bad code stored")
	}
}

func TestReportsRefusalStreakGap(t *testing.T) {
	db := fixture(t)
	node(t, db, "n1", "u1", now-60)
	RecordReportRefusal(db, "n1", "network_consent_required", now-2*ReportStreakGap)
	RecordReportRefusal(db, "n1", "binding_mismatch", now-10)
	var first, count int64
	var code string
	db.QueryRow(`SELECT first_at,refusals,code FROM instance_network_refusals WHERE instance_id='n1'`).Scan(&first, &count, &code)
	if first != now-10 || count != 1 || code != "binding_mismatch" {
		t.Fatalf("streak after a gap: first=%d count=%d code=%s", first, count, code)
	}
	if alerts, _ := Scan(db, now, ""); len(alerts) != 0 {
		t.Fatalf("new streak alerted at once: %v", kinds(alerts))
	}
}

func TestReportsRefusedMailOncePerStreak(t *testing.T) {
	db := fixture(t)
	node(t, db, "n1", "u1", now-60)
	first := now - ReportRefusedAfter - 300
	RecordReportRefusal(db, "n1", "network_consent_required", first)
	RecordReportRefusal(db, "n1", "network_consent_required", now-20)
	var mails []string
	send := func(to, subject, body string) error {
		mails = append(mails, to+"|"+subject+"|"+body)
		return nil
	}
	if n, err := MailPass(db, now, "https://openwises.com", true, send); err != nil || n != 1 {
		t.Fatalf("first pass = %d, %v", n, err)
	}
	m := mails[0]
	for _, want := range []string{"u1@example.com|", "还没开启自动接入", "automatic networking",
		"https://openwises.com/instances/v1/onboarding/network?instance_id=n1"} {
		if !strings.Contains(m, want) {
			t.Fatalf("mail lacks %q:\n%s", want, m)
		}
	}
	// Heartbeats keep arriving: still one mail for this streak.
	exec(t, db, `UPDATE instance_registrations SET last_issued_at=? WHERE instance_id='n1'`, now)
	if n, _ := MailPass(db, now+300, "https://openwises.com", true, send); n != 0 || len(mails) != 1 {
		t.Fatalf("second pass mailed again: %d", len(mails))
	}
	// Accepted report, then refused again for 30+ min: re-armed.
	ClearReportRefusal(db, "n1")
	MailPass(db, now+600, "https://openwises.com", true, send)
	again := now + 86400 // another UTC day (one mail per node, kind and day)
	RecordReportRefusal(db, "n1", "network_consent_required", again)
	RecordReportRefusal(db, "n1", "network_consent_required", again+ReportRefusedAfter+60)
	exec(t, db, `UPDATE instance_registrations SET last_issued_at=? WHERE instance_id='n1'`, again+ReportRefusedAfter+60)
	if n, _ := MailPass(db, again+ReportRefusedAfter+90, "https://openwises.com", true, send); n != 1 || len(mails) != 2 {
		t.Fatalf("new streak not mailed: %d", len(mails))
	}
	// A failed send is retried up to MailMaxAttempts.
	db2 := fixture(t)
	node(t, db2, "n2", "u2", now-60)
	RecordReportRefusal(db2, "n2", "report_replay", first)
	RecordReportRefusal(db2, "n2", "report_replay", now-20)
	fails := 0
	failing := func(string, string, string) error { fails++; return errors.New("smtp down") }
	for i := 0; i < 5; i++ {
		MailPass(db2, now+int64(i), "https://openwises.com", true, failing)
	}
	if fails != int(MailMaxAttempts) {
		t.Fatalf("attempts = %d", fails)
	}
}
