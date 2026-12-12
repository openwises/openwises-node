package ops

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	_ "modernc.org/sqlite"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type expiringSendFunc func(context.Context, ExpiringMessage) (NoticeDelivery, error)

func (f expiringSendFunc) Send(c context.Context, m ExpiringMessage) (NoticeDelivery, error) {
	return f(c, m)
}
func expiringFixture(t *testing.T, lang bool) (*sql.DB, *ExpiringNotifier) {
	t.Helper()
	db, e := sql.Open("sqlite", filepath.Join(t.TempDir(), "notices.db"))
	if e != nil {
		t.Fatal(e)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { db.Close() })
	extra := ""
	if lang {
		extra = ",lang TEXT"
	}
	_, e = db.Exec(`CREATE TABLE users(id INTEGER PRIMARY KEY,username TEXT NOT NULL,email TEXT NOT NULL DEFAULT '',status TEXT NOT NULL,expires_at INTEGER,notified_expiring_at INTEGER` + extra + `);CREATE TABLE audit_log(id INTEGER PRIMARY KEY,actor TEXT NOT NULL,action TEXT NOT NULL,target TEXT NOT NULL,detail TEXT NOT NULL,created_at INTEGER NOT NULL);`)
	if e != nil {
		t.Fatal(e)
	}
	return db, &ExpiringNotifier{DB: db, NoticeDays: 4, BaseURL: "https://instance.example.invalid", Now: func() time.Time { return time.Unix(100, 0) }}
}
func expiryExec(t *testing.T, db *sql.DB, q string, args ...any) {
	t.Helper()
	if _, e := db.Exec(q, args...); e != nil {
		t.Fatal(e)
	}
}
func expiryAdd(t *testing.T, db *sql.DB, id, seconds int64, lang, email string) {
	t.Helper()
	expiryExec(t, db, `INSERT INTO users(id,username,email,status,expires_at,lang) VALUES(?,?,?,'active',?,?)`, id, fmt.Sprintf("synthetic%d", id), email, 100+seconds, lang)
}
func expiryCount(t *testing.T, db *sql.DB, q string) int {
	t.Helper()
	var n int
	if e := db.QueryRow(q).Scan(&n); e != nil {
		t.Fatal(e)
	}
	return n
}
func TestExpiringWindowLanguageAndRecordedDelivery(t *testing.T) {
	db, n := expiringFixture(t, true)
	for _, c := range []struct {
		id, s       int64
		lang, email string
	}{{1, 1, "en", "one@example.invalid"}, {2, expiryDay * 3 / 2, "zh", "two@example.invalid"}, {3, expiryDay * 5 / 2, "en", "three@example.invalid"}, {4, expiryDay * 7 / 2, "en", "four@example.invalid"}, {5, expiryDay * 4, "EN", "five@example.invalid"}, {6, 0, "en", "now@example.invalid"}, {7, expiryDay*4 + 1, "en", "late@example.invalid"}, {8, expiryDay, "en", ""}} {
		expiryAdd(t, db, c.id, c.s, c.lang, c.email)
	}
	expiryAdd(t, db, 9, expiryDay, "en", "marked@example.invalid")
	expiryExec(t, db, "UPDATE users SET notified_expiring_at=50 WHERE id=9")
	expiryAdd(t, db, 10, expiryDay, "en", "suspended@example.invalid")
	expiryExec(t, db, "UPDATE users SET status='suspended' WHERE id=10")
	var seen []ExpiringMessage
	n.Sender = expiringSendFunc(func(_ context.Context, m ExpiringMessage) (NoticeDelivery, error) {
		if expiryCount(t, db, "SELECT COUNT(*) FROM users WHERE notified_expiring_at=100") != 6 {
			t.Fatal("send before complete marker commit")
		}
		seen = append(seen, m)
		return NoticeDelivery{true, true}, nil
	})
	out, e := n.ExpiringNotices(context.Background())
	if e != nil || len(out) != 6 || len(seen) != 5 {
		t.Fatal(e, len(out), len(seen))
	}
	for _, v := range out {
		if !v.Result.Selected || !v.Result.Marked || v.Result.MarkerOutcomeUnknown || v.Err != nil {
			t.Fatal("missing durable marker")
		}
	}
	if !strings.Contains(seen[0].Text, "about 1 day(s)") || !strings.Contains(seen[1].Text, "约 2 天") || !strings.Contains(seen[2].Text, "about 2 day(s)") || !strings.Contains(seen[3].Text, "about 4 day(s)") || !strings.Contains(seen[4].Text, "约 4 天") {
		t.Fatal("source rounding/language changed")
	}
	for _, m := range seen {
		if (!strings.Contains(m.Subject, "OpenWises") || !strings.Contains(m.Text, "OpenWises")) || !strings.HasSuffix(m.Text, "\n\nhttps://instance.example.invalid/portal\n") {
			t.Fatal("wrong brand/link")
		}
		raw, _ := json.Marshal(m)
		if strings.Contains(string(raw), m.To) || strings.Contains(fmt.Sprintf("%+v %#v %+v %#v", m, m, &m, &m), m.To) {
			t.Fatal("format exposed personal delivery data")
		}
	}
	if out[5].Result.Attempted || out[5].Result.Delivered || expiryCount(t, db, "SELECT COUNT(*) FROM audit_log WHERE action='mail.sent' AND actor='system' AND detail LIKE '%OpenWises%'") != 5 {
		t.Fatal("missing-email/audit behavior changed")
	}
	again, e := n.ExpiringNotices(context.Background())
	if e != nil || len(again) != 0 || len(seen) != 5 {
		t.Fatal("repeat delivered selected again")
	}
}
func TestExpiringFailureAndMissingDependencies(t *testing.T) {
	for _, kind := range []string{"nilSender", "sendFailure", "disabledMail", "unconfirmed", "markerAbort", "auditAbort", "noLang", "zeroDays", "badOrigin"} {
		t.Run(kind, func(t *testing.T) {
			db, n := expiringFixture(t, kind != "noLang")
			if kind == "noLang" {
				expiryExec(t, db, `INSERT INTO users VALUES(1,'synthetic1','one@example.invalid','active',200,NULL)`)
			} else {
				expiryAdd(t, db, 1, 100, "en", "one@example.invalid")
			}
			calls := 0
			n.Sender = expiringSendFunc(func(_ context.Context, m ExpiringMessage) (NoticeDelivery, error) {
				calls++
				if kind == "noLang" && !strings.Contains(m.Text, "你好") {
					t.Fatal("missing source lang fallback")
				}
				switch kind {
				case "sendFailure":
					return NoticeDelivery{Attempted: true}, errors.New("private adapter detail must not escape")
				case "disabledMail":
					return NoticeDelivery{}, nil
				case "unconfirmed":
					return NoticeDelivery{Attempted: true}, nil
				}
				return NoticeDelivery{true, true}, nil
			})
			switch kind {
			case "nilSender":
				n.Sender = nil
			case "markerAbort":
				expiryAdd(t, db, 2, 100, "en", "two@example.invalid")
				expiryExec(t, db, `CREATE TRIGGER marker_fail BEFORE UPDATE OF notified_expiring_at ON users BEGIN SELECT RAISE(ABORT,'synthetic marker');END`)
			case "auditAbort":
				expiryExec(t, db, `CREATE TRIGGER audit_fail BEFORE INSERT ON audit_log BEGIN SELECT RAISE(ABORT,'synthetic audit');END`)
			case "zeroDays":
				n.NoticeDays = 0
			case "badOrigin":
				n.BaseURL = "https://user:secret@example.invalid"
			}
			out, e := n.ExpiringNotices(context.Background())
			marked := expiryCount(t, db, "SELECT COUNT(*) FROM users WHERE notified_expiring_at IS NOT NULL")
			switch kind {
			case "nilSender", "markerAbort", "badOrigin":
				if e == nil || marked != 0 || calls != 0 {
					t.Fatal("dependency/failure touched marker/send", e, marked, calls)
				}
				if kind == "markerAbort" && (len(out) != 2 || out[0].Result.UserID != 1 || out[1].Result.UserID != 2 || !out[0].Result.Selected || !out[1].Result.Selected || out[0].Result.Marked || out[1].Result.Marked) {
					t.Fatal("selected observation lost after rollback", out)
				}
			case "zeroDays":
				if e != nil || len(out) != 0 || marked != 0 || calls != 0 {
					t.Fatal("zero-day source empty window changed")
				}
			case "sendFailure":
				if e != nil || len(out) != 1 || out[0].Err != ErrNoticeSend || !out[0].Result.Attempted || out[0].Result.Delivered || !out[0].Result.DeliveryUnknown || !out[0].Result.AuditRecorded || marked != 1 {
					t.Fatal("failed send fabricated delivery", e, out)
				}
				var detail string
				if err := db.QueryRow("SELECT detail FROM audit_log WHERE action='mail.failed'").Scan(&detail); err != nil || strings.Contains(detail, "private adapter") {
					t.Fatal("raw adapter error leaked")
				}
			case "disabledMail":
				if e != nil || out[0].Result.Attempted || out[0].Result.Delivered || marked != 1 || expiryCount(t, db, "SELECT COUNT(*) FROM audit_log") != 0 {
					t.Fatal("disabled mail fabricated attempt/audit")
				}
			case "unconfirmed":
				if e != nil || out[0].Err != ErrNoticeSendUnknown || !out[0].Result.DeliveryUnknown || out[0].Result.Delivered || marked != 1 {
					t.Fatal("unknown became delivered")
				}
			case "auditAbort":
				if e != ErrNoticeAudit || !out[0].Result.Delivered || out[0].Result.AuditRecorded || marked != 1 || expiryCount(t, db, "SELECT COUNT(*) FROM audit_log") != 0 {
					t.Fatal("audit failure erased observed delivery", e, out)
				}
			case "noLang":
				if e != nil || calls != 1 || !out[0].Result.Delivered {
					t.Fatal("legacy schema default failed", e, out)
				}
			}
			if marked == 1 {
				before := calls
				again, e := n.ExpiringNotices(context.Background())
				if e != nil || len(again) != 0 || calls != before {
					t.Fatal("failed/skipped reminder was automatically resent")
				}
			}
		})
	}
}
func TestExpiringIndependentNotifiersClaimOnce(t *testing.T) {
	db, n := expiringFixture(t, true)
	expiryAdd(t, db, 1, 100, "en", "one@example.invalid")
	entered, release := make(chan struct{}), make(chan struct{})
	n.Sender = expiringSendFunc(func(context.Context, ExpiringMessage) (NoticeDelivery, error) {
		close(entered)
		<-release
		return NoticeDelivery{true, true}, nil
	})
	done := make(chan error, 1)
	go func() { _, e := n.ExpiringNotices(context.Background()); done <- e }()
	<-entered
	other := &ExpiringNotifier{DB: db, NoticeDays: 4, BaseURL: n.BaseURL, Now: n.Now, Sender: expiringSendFunc(func(context.Context, ExpiringMessage) (NoticeDelivery, error) {
		t.Error("overlap resent marked row")
		return NoticeDelivery{}, nil
	})}
	out, e := other.ExpiringNotices(context.Background())
	close(release)
	first := <-done
	if e != nil || first != nil || len(out) != 0 || expiryCount(t, db, "SELECT COUNT(*) FROM audit_log") != 1 {
		t.Fatal("two notifiers did not preserve mark-before-send", e, first)
	}
}
