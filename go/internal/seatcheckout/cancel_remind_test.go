package seatcheckout

import (
	"strings"
	"testing"
)

// -15a D: 7/3/1-day reminders for a stopped renewal and the 2 h lapse.
func TestCancelPendingRemindersAndLapse(t *testing.T) {
	const now = int64(1_800_000_000)
	day := int64(86400)
	seat := func(end int64) *lifeSeat {
		x := &lifeSeat{status: "active", cape: 1, periodEnd: end}
		x.lc = ComputeLifecycle(x.status, x.periodEnd, x.cape, 0, 0, now)
		return x
	}
	for _, c := range []struct {
		left, want int64
	}{{10 * day, 0}, {7 * day, 7}, {5 * day, 7}, {3 * day, 3}, {2 * day, 3}, {day, 1}, {3600, 1}} {
		if got := cancelRemindDay(seat(now+c.left), now); got != c.want {
			t.Errorf("%d s left: day %d want %d", c.left, got, c.want)
		}
	}
	// Renewing seats, pricing-change seats and ended seats get none.
	x := seat(now + 2*day)
	x.cape = 0
	if cancelRemindDay(x, now) != 0 {
		t.Error("renewing seat reminded")
	}
	x = seat(now + 2*day)
	x.reason = ReasonPricingChanged
	if cancelRemindDay(x, now) != 0 {
		t.Error("pricing-change seat reminded")
	}
	if cancelRemindDay(seat(now-60), now) != 0 {
		t.Error("ended seat reminded")
	}
	// Lapse: active for 2 h after the period end, then expired at the end.
	if l := ComputeLifecycle("active", now-LapseSeconds+60, 1, 0, 0, now); l.State != LifeActive {
		t.Fatalf("inside lapse window: %+v", l)
	}
	if l := ComputeLifecycle("active", now-LapseSeconds, 1, 0, 0, now); l.State != LifeExpired || l.ExpiredAt != now-LapseSeconds {
		t.Fatalf("after lapse: %+v", l)
	}
	s, b := LifecycleMail(NoticeCancelPending, "Claude Max", MailNode{Label: "#3 Hanoi", No: 3, Slug: "hanoi"}, Lifecycle{ExpiredAt: now + day}, "https://openwises.com")
	if !strings.Contains(s, "即将到期") || !strings.Contains(b, "https://openwises.com/account/subscriptions") || !strings.Contains(b, "will not renew") {
		t.Fatalf("%s\n%s", s, b)
	}
}

func TestCompensationRules(t *testing.T) {
	for _, c := range []struct {
		sold, avail int64
		ok          bool
		lost        int64
	}{{10, 8, false, 20}, {10, 7, true, 30}, {4, 3, true, 25}, {5, 5, false, 0}, {0, 0, false, 0}, {8, 0, true, 100}, {4, 8, false, 0}} {
		if ok, lost := CompensationFor(c.sold, c.avail); ok != c.ok || lost != c.lost {
			t.Errorf("%d/%d: %v %d", c.sold, c.avail, ok, lost)
		}
	}
	if CompensationAmount(3000, 3*86400, "month") != 300 || CompensationAmount(3650, 86400, "year") != 10 || CompensationAmount(0, 5, "month") != 0 {
		t.Fatal("amount")
	}
}
