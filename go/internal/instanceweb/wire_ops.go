package instanceweb

import (
	"context"
	"errors"
	"time"

	"openwises/platform/internal/ops"
)

// Expiring-plan notices (enforce._expiring_notices) through Root's
// ops.ExpiringNotifier, with the instance mail configuration as the Sender.

// wireExpiringSender adapts mailer.send to ops.ExpiringSender. Like
// Python's mailer.send (which returns (False, "") without trying when mail
// is not configured or delivery is disabled), an unconfigured or disabled
// mailer is reported as "not attempted" and nothing is sent.
type wireExpiringSender struct{ a *App }

var errWireMailFailed = errors.New("mail delivery failed")

func (s wireExpiringSender) Send(ctx context.Context, m ops.ExpiringMessage) (ops.NoticeDelivery, error) {
	a := s.a
	if a.Mail == nil || m.To == "" || !a.mailConfigured(ctx) {
		return ops.NoticeDelivery{}, nil
	}
	ok, errText := a.Mail.Send(ctx, m.To, m.Subject, m.Text, "")
	if ok {
		return ops.NoticeDelivery{Attempted: true, Delivered: true}, nil
	}
	if errText == "" {
		// mailer.send returned (False, "") after the configuration check:
		// treat as not attempted, as Python audits nothing in that case.
		return ops.NoticeDelivery{}, nil
	}
	return ops.NoticeDelivery{Attempted: true}, errWireMailFailed
}

// ExpiringNotifierFor builds the notifier from the same settings Python's
// enforce used: PLATFORM_EXPIRING_NOTICE_DAYS (expiring_notice_days) and
// PLATFORM_BASE_URL (portal_url() = base_url + "/portal").
func ExpiringNotifierFor(a *App) *ops.ExpiringNotifier {
	return &ops.ExpiringNotifier{DB: a.Store.DB, Sender: wireExpiringSender{a},
		NoticeDays: int64(a.Settings.ExpiringNoticeDays), BaseURL: a.Settings.BaseURL, Now: a.Now}
}

// DefaultExpiringInterval is Python's enforce cadence: `python -m
// app.enforce --loop` runs check_all (which includes the expiring notices)
// every 60 seconds; the --check-all timer variant runs the same pass.
const DefaultExpiringInterval = 60 * time.Second

// RunExpiringNotices runs one pass immediately and then every interval
// until ctx ends, logging failures (like the Python loop, a failed pass
// does not stop the loop).
func RunExpiringNotices(ctx context.Context, a *App, interval time.Duration) {
	// RC7: the live Python _expiring_notices port (expiringPass), the same
	// pass CheckAll runs; ops.ExpiringNotifier's texts carried an
	// "OpenWises" brand the live instance does not send.
	pass := func() {
		if err := a.expiringPass(ctx, func(m string) { a.logf("instance: %s", m) }); err != nil && !errors.Is(err, context.Canceled) {
			a.logf("instance: expiring notices: %v", err)
		}
	}
	pass()
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			pass()
		}
	}
}
