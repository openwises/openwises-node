package seatcheckout

import (
	"strings"
	"testing"
)

func TestComputeLifecycle(t *testing.T) {
	const now = int64(1_800_000_000)
	day := int64(86400)
	for _, c := range []struct {
		name                         string
		status                       string
		periodEnd, cape, rev, grace  int64
		state                        string
		graceUntil, expired, deleted int64
		filesDeleted                 bool
	}{
		{"new", "", 0, 0, 0, 0, LifePending, 0, 0, 0, false},
		{"active", "active", now + day, 0, 0, 0, LifeActive, 0, 0, 0, false},
		{"active renewing past end (invoice on its way)", "active", now - 600, 0, 0, 0, LifeActive, 0, 0, 0, false},
		{"stopped and over", "active", now - day, 1, 0, 0, LifeExpired, 0, now - day, now - day + RetentionSeconds, false},
		{"grace", "past_due", now - day, 0, 0, now + day, LifeGrace, now + day, 0, 0, false},
		{"grace legacy row", "past_due", now - day, 0, 0, 0, LifeGrace, now - day + GraceSeconds, 0, 0, false},
		{"grace over", "unpaid", now - 5*day, 0, 0, now - day, LifeExpired, 0, now - day, now - day + RetentionSeconds, false},
		{"canceled in grace", "canceled", now - day, 1, 0, now + day, LifeGrace, now + day, 0, 0, false},
		{"canceled runs to end", "canceled", now + day, 1, 0, 0, LifeActive, 0, 0, 0, false},
		{"canceled over", "canceled", now - 31*day, 1, 0, 0, LifeExpired, 0, now - 31*day, now - day, true},
		{"revoked", "revoked", now + 9*day, 1, now - 2*day, 0, LifeRevoked, 0, now - 2*day, now + 28*day, false},
		{"never paid", "incomplete_expired", 0, 0, 0, 0, LifeExpired, 0, 0, 0, false},
	} {
		l := ComputeLifecycle(c.status, c.periodEnd, c.cape, c.rev, c.grace, now)
		if l.State != c.state || l.GraceUntil != c.graceUntil || l.ExpiredAt != c.expired || l.DeleteAt != c.deleted || l.FilesDeleted != c.filesDeleted {
			t.Errorf("%s: %+v", c.name, l)
		}
	}
}

func TestLifecycleMailText(t *testing.T) {
	s, b := LifecycleMail(NoticePaymentFailed, "Claude Max", MailNode{Label: "#3 Hanoi", No: 3, Slug: "hanoi"}, Lifecycle{GraceUntil: 1_800_000_000}, "https://openwises.com")
	if !strings.Contains(s, "续费失败，请更新付款方式") || !strings.Contains(b, "https://openwises.com/account/subscriptions") || !strings.Contains(b, "Update payment") {
		t.Fatalf("%s\n%s", s, b)
	}
	s, b = LifecycleMail(NoticeDeleteFirst, "Claude Max", MailNode{Label: "#3 Hanoi", No: 3, Slug: "hanoi"}, Lifecycle{ExpiredAt: 1_800_000_000, DeleteAt: 1_802_592_000}, "https://openwises.com")
	if !strings.Contains(s, "即将删除") || !strings.Contains(b, "https://openwises.com/n/3-hanoi") || !strings.Contains(b, "#3 Hanoi") || !strings.Contains(b, "same seat and files") {
		t.Fatalf("%s\n%s", s, b)
	}
}
