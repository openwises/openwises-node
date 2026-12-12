package nodealerts

import (
	"strings"
	"testing"
)

// 2026-11-28: a job that keeps failing on a transient cause is never
// stopped; after QueueFailingAlertAfter it is a KindNetworkFailing alert,
// mailed once per episode, cleared (and re-armed) by the first success.
func TestFailingNetworkJobAlertsOnce(t *testing.T) {
	db := fixture(t)
	node(t, db, "inst-f", "u1", now-60)
	node(t, db, "inst-young", "u1", now-60)
	queueRow(t, db, "inst-f", "ready", "publication_pending", 0)
	queueRow(t, db, "inst-young", "ready", "publication_pending", 0)
	exec(t, db, `ALTER TABLE instance_network_queue ADD COLUMN failing_since INTEGER NOT NULL DEFAULT 0`)
	exec(t, db, `UPDATE instance_network_queue SET failing_since=? WHERE instance_id='inst-f'`, now-QueueFailingAlertAfter-60)
	exec(t, db, `UPDATE instance_network_queue SET failing_since=? WHERE instance_id='inst-young'`, now-600)
	failing := func() []Alert {
		all, err := Scan(db, now, "")
		if err != nil {
			t.Fatal(err)
		}
		var out []Alert
		for _, a := range all {
			if a.Kind == KindNetworkFailing {
				out = append(out, a)
			}
		}
		return out
	}
	got := failing()
	if len(got) != 1 || got[0].InstanceID != "inst-f" || got[0].Detail != "publication_pending" || got[0].Since != now-QueueFailingAlertAfter-60 {
		t.Fatalf("failing alerts = %+v", got)
	}
	if back, ok := FromMap(ToMap(got[0])); !ok || back.Kind != KindNetworkFailing {
		t.Fatalf("wire round trip %+v %v", back, ok)
	}
	box := &adminBox{}
	if n, err := DeadJobMailPass(db, now, "https://admin.example.com", []string{"ops@example.com"}, box.send); err != nil || n != 1 {
		t.Fatalf("first pass = %d, %v", n, err)
	}
	m := box.sent[0]
	for _, want := range []string{"网络任务持续失败", "keeps failing", "publication_pending", "Cloudflare"} {
		if !strings.Contains(m.subject+m.body, want) {
			t.Fatalf("mail lacks %q:\n%s\n%s", want, m.subject, m.body)
		}
	}
	if n, _ := DeadJobMailPass(db, now+300, "https://admin.example.com", []string{"ops@example.com"}, box.send); n != 0 {
		t.Fatalf("repeat mail %d", n)
	}
	// Success ends the episode: no alert, the mail record goes.
	exec(t, db, `UPDATE instance_network_queue SET failing_since=0,last_failure='' WHERE instance_id='inst-f'`)
	if got := failing(); len(got) != 0 {
		t.Fatalf("recovered job alerts: %+v", got)
	}
	if _, err := DeadJobMailPass(db, now+600, "https://admin.example.com", []string{"ops@example.com"}, box.send); err != nil {
		t.Fatal(err)
	}
	var left int
	_ = db.QueryRow(`SELECT COUNT(*) FROM node_alert_dead_mail`).Scan(&left)
	if left != 0 {
		t.Fatalf("mail records left: %d", left)
	}
}
