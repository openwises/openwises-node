package nodealerts

import (
	"database/sql"
	"strings"
	"testing"
)

const queueSchema = `CREATE TABLE IF NOT EXISTS instance_network_queue(
 instance_id TEXT PRIMARY KEY,owner_id TEXT NOT NULL,device_id TEXT NOT NULL,
 sequence INTEGER NOT NULL,seen_at INTEGER NOT NULL,payload TEXT NOT NULL,digest TEXT NOT NULL,
 published_sequence INTEGER NOT NULL DEFAULT 0,next_at INTEGER NOT NULL DEFAULT 0,
 attempts INTEGER NOT NULL DEFAULT 0,lease TEXT,lease_until INTEGER NOT NULL DEFAULT 0,
 published_digest TEXT NOT NULL DEFAULT '',
 queue_state TEXT NOT NULL DEFAULT 'ready',queue_revision INTEGER NOT NULL DEFAULT 1,
 last_failure TEXT NOT NULL DEFAULT '',terminal_at INTEGER NOT NULL DEFAULT 0,
 recovery_count INTEGER NOT NULL DEFAULT 0)`

func queueRow(t *testing.T, db *sql.DB, iid, state, reason string, terminal int64) {
	t.Helper()
	exec(t, db, queueSchema)
	exec(t, db, `INSERT INTO instance_network_queue(instance_id,owner_id,device_id,sequence,seen_at,payload,digest,queue_state,last_failure,terminal_at)
 VALUES(?,?,?,1,?,'{}','d',?,?,?) ON CONFLICT(instance_id) DO UPDATE SET queue_state=excluded.queue_state,last_failure=excluded.last_failure,terminal_at=excluded.terminal_at`,
		iid, "u1", "dev-"+iid, now-7200, state, reason, terminal)
}

type adminBox struct{ sent []sentAdmin }

type sentAdmin struct{ to, subject, body string }

func (b *adminBox) send(to, subject, body string) error {
	b.sent = append(b.sent, sentAdmin{to, subject, body})
	return nil
}

func deadAlerts(t *testing.T, db *sql.DB) []Alert {
	t.Helper()
	all, err := Scan(db, now, "")
	if err != nil {
		t.Fatal(err)
	}
	var out []Alert
	for _, a := range all {
		if a.Kind == KindNetworkDead {
			out = append(out, a)
		}
	}
	return out
}

// The Hanoi #3 case: a job dead with freshness_invalid alerts in 节点告警
// and mails the admins once; later passes send nothing; consent_not_allowed
// never alerts; a recovered job clears and re-arms the next episode.
func TestDeadNetworkJobAlertsOnce(t *testing.T) {
	db := fixture(t)
	node(t, db, "inst-dead", "u1", now-60)
	node(t, db, "inst-consent", "u1", now-60)
	queueRow(t, db, "inst-dead", "dead", "freshness_invalid", now-3600)
	queueRow(t, db, "inst-consent", "dead", "consent_not_allowed", now-3600)
	got := deadAlerts(t, db)
	if len(got) != 1 || got[0].InstanceID != "inst-dead" || got[0].Detail != "freshness_invalid" || got[0].Since != now-3600 {
		t.Fatalf("dead alerts = %+v", got)
	}
	box := &adminBox{}
	recipients := []string{"ops@example.com", "kris@example.com"}
	n, err := DeadJobMailPass(db, now, "https://admin.example.com", recipients, box.send)
	if err != nil || n != 2 || len(box.sent) != 2 {
		t.Fatalf("first pass = %d, %v, mails %d", n, err, len(box.sent))
	}
	m := box.sent[0]
	for _, want := range []string{"网络任务已停止", "需要节点重新上报", "A fresh node report is required", "freshness_invalid",
		"https://admin.example.com/admin/node-tasks?", "q=inst-dead", "state=dead", "恢复任务", "Restore task"} {
		if !strings.Contains(m.subject+m.body, want) {
			t.Fatalf("mail lacks %q:\n%s\n%s", want, m.subject, m.body)
		}
	}
	if strings.Contains(m.subject, "inst-dead") {
		t.Fatalf("subject names the instance id: %s", m.subject)
	}
	for i := 0; i < 3; i++ {
		if n, err := DeadJobMailPass(db, now+int64(i+1)*300, "https://admin.example.com", recipients, box.send); err != nil || n != 0 {
			t.Fatalf("repeat pass = %d, %v", n, err)
		}
	}
	if len(box.sent) != 2 {
		t.Fatalf("repeat mails: %d", len(box.sent))
	}
	// Retried: the job leaves dead, the alert and its mail record clear.
	queueRow(t, db, "inst-dead", "ready", "", 0)
	if got := deadAlerts(t, db); len(got) != 0 {
		t.Fatalf("recovered job still alerts: %+v", got)
	}
	if _, err := DeadJobMailPass(db, now+3600, "https://admin.example.com", recipients, box.send); err != nil {
		t.Fatal(err)
	}
	var left int
	_ = db.QueryRow(`SELECT COUNT(*) FROM node_alert_dead_mail`).Scan(&left)
	if left != 0 {
		t.Fatalf("mail records left: %d", left)
	}
	// It dies again later: a new episode, mailed once more.
	queueRow(t, db, "inst-dead", "dead", "enroll_failed", now+1800)
	if n, _ := DeadJobMailPass(db, now+3700, "https://admin.example.com", recipients[:1], box.send); n != 1 {
		t.Fatalf("new episode mails = %d", n)
	}
}

func TestDeadNetworkJobConsentNeverAlerts(t *testing.T) {
	db := fixture(t)
	node(t, db, "inst-c", "u1", now-60)
	queueRow(t, db, "inst-c", "dead", "consent_not_allowed", now-600)
	if got := deadAlerts(t, db); len(got) != 0 {
		t.Fatalf("consent alerts = %+v", got)
	}
	box := &adminBox{}
	if n, err := DeadJobMailPass(db, now, "https://admin.example.com", []string{"ops@example.com"}, box.send); err != nil || n != 0 || len(box.sent) != 0 {
		t.Fatalf("pass = %d, %v", n, err)
	}
}

// Without the hub queue table the pass and Scan read as nothing dead.
func TestDeadNetworkJobNoQueueTable(t *testing.T) {
	db := fixture(t)
	node(t, db, "inst-x", "u1", now-60)
	if got := deadAlerts(t, db); len(got) != 0 {
		t.Fatalf("alerts = %+v", got)
	}
	if n, err := DeadJobMailPass(db, now, "https://admin.example.com", []string{"ops@example.com"}, (&adminBox{}).send); err != nil || n != 0 {
		t.Fatalf("pass = %d, %v", n, err)
	}
}

func TestDeadNetworkJobWireForm(t *testing.T) {
	a := Alert{InstanceID: "inst-w", Kind: KindNetworkDead, Since: now, Detail: "publication_pending"}
	back, ok := FromMap(ToMap(a))
	if !ok || back.Kind != KindNetworkDead || back.Detail != "publication_pending" {
		t.Fatalf("round trip = %+v, %v", back, ok)
	}
	en, zh := DeadJobText("publication_pending")
	if !strings.Contains(en, "Publication not confirmed") || !strings.Contains(zh, "尚未确认发布") {
		t.Fatalf("text %q / %q", en, zh)
	}
}
