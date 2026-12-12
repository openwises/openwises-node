package instanceweb

import (
	"context"
	"sync"
	"testing"
	"time"
)

type wireFakeMail struct {
	mu   sync.Mutex
	sent []string
	ok   bool
	err  string
}

func (f *wireFakeMail) Send(_ context.Context, to, subject, text, _ string) (bool, string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sent = append(f.sent, to+"|"+subject)
	return f.ok, f.err
}

func wireExpiringApp(t *testing.T, mailOn bool) (*App, *wireFakeMail) {
	g := loadGolden(t)
	a, _ := goldenApp(t, g, "base")
	// alice (expires T0+10d) and erin (T0+1h) are active; with a 12-day
	// lead both are selected once. The base world configures SMTP in kv.
	a.Settings.ExpiringNoticeDays = 12
	if !mailOn {
		if err := a.Store.KVSet(context.Background(), "mail_delivery_enabled", "0", g.T0); err != nil {
			t.Fatal(err)
		}
	}
	f := &wireFakeMail{ok: true}
	a.Mail = f
	return a, f
}

func notified(t *testing.T, a *App) map[int64]int64 {
	rows, err := a.Store.Rows(context.Background(), "SELECT id, notified_expiring_at FROM users WHERE notified_expiring_at IS NOT NULL")
	if err != nil {
		t.Fatal(err)
	}
	out := map[int64]int64{}
	for _, r := range rows {
		id, _ := toInt64(r["id"])
		at, _ := toInt64(r["notified_expiring_at"])
		out[id] = at
	}
	return out
}

func TestExpiringNoticesMailDisabledSendsNothing(t *testing.T) {
	a, f := wireExpiringApp(t, false)
	out, err := ExpiringNotifierFor(a).ExpiringNotices(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(f.sent) != 0 {
		t.Fatalf("mail disabled but sent %v", f.sent)
	}
	if len(out) == 0 {
		t.Fatal("expected selected users")
	}
	for _, o := range out {
		if !o.Result.Marked || o.Result.Attempted || o.Result.Delivered {
			t.Fatalf("outcome %+v", o.Result)
		}
	}
	// marked anyway (Python marks before sending) and never retried
	if n := len(notified(t, a)); n != len(out) {
		t.Fatalf("marked %d, selected %d", n, len(out))
	}
}

func TestExpiringNoticesEachUserMarkedOnce(t *testing.T) {
	a, f := wireExpiringApp(t, true)
	n := ExpiringNotifierFor(a)
	first, err := n.ExpiringNotices(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	marks := notified(t, a)
	if len(first) != 2 || len(marks) != 2 || len(f.sent) != 2 {
		t.Fatalf("first pass: selected %d marked %d sent %v", len(first), len(marks), f.sent)
	}
	// a second pass later selects nobody and sends nothing
	later := a.Now().Add(time.Minute)
	a.Now = func() time.Time { return later }
	second, err := ExpiringNotifierFor(a).ExpiringNotices(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(second) != 0 || len(f.sent) != 2 {
		t.Fatalf("second pass: selected %d, sent %v", len(second), f.sent)
	}
	again := notified(t, a)
	for id, at := range marks {
		if again[id] != at {
			t.Fatalf("user %d re-marked %d -> %d", id, at, again[id])
		}
	}
	rows, _ := a.Store.Rows(context.Background(), "SELECT COUNT(*) AS n FROM audit_log WHERE action='mail.sent'")
	if c, _ := toInt64(rows[0]["n"]); c != 2 {
		t.Fatalf("mail.sent audit rows %d", c)
	}
}

func TestRunExpiringNoticesLoop(t *testing.T) {
	a, f := wireExpiringApp(t, true)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { RunExpiringNotices(ctx, a, 10*time.Millisecond); close(done) }()
	time.Sleep(80 * time.Millisecond)
	cancel()
	<-done
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.sent) != 2 {
		t.Fatalf("loop sent %v, want each user exactly once", f.sent)
	}
}
