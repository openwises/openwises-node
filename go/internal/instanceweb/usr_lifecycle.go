package instanceweb

import (
	"context"
	"regexp"
)

// usrLifecycle implements UserLifecycle (lifecycle.go) with the pilot node
// user-delete semantics: Delete tombstones billed users after their
// renewals are stopped (and hard-deletes the rest); Suspend / Restore are
// enforce.suspend / restore followed by pause_renewals / resume_renewals.
// The admin action handler calls the same functions; it adds the
// per-outcome messages web.py shows.
type usrLifecycle struct{ a *App }

var _ UserLifecycle = usrLifecycle{}

// UsrLifecycle returns the user lifecycle of a.
func UsrLifecycle(a *App) UserLifecycle { return usrLifecycle{a} }

func (l usrLifecycle) Delete(ctx context.Context, uid int64, actor string) (bool, error) {
	return l.a.usrDeleteUser(ctx, uid, actor)
}

// Suspend: the account is suspended even when the renewal pause then
// fails; the error reports the unconfirmed pause (web.py's message).
func (l usrLifecycle) Suspend(ctx context.Context, uid int64, actor string) (bool, error) {
	if err := l.a.usrSuspend(ctx, uid, "", actor); err != nil {
		return false, err
	}
	done, err := UsrRenewals(l.a).PauseRenewals(ctx, uid, actor)
	return len(done) > 0, err
}

func (l usrLifecycle) Restore(ctx context.Context, uid int64, actor string) (bool, error) {
	if err := l.a.usrRestore(ctx, uid, actor); err != nil {
		return false, err
	}
	done, err := UsrRenewals(l.a).ResumeRenewals(ctx, uid, actor)
	return len(done) > 0, err
}

// i18n._AUDIT_RULES.
var usrAuditRules = []struct {
	re  *regexp.Regexp
	out string
}{
	{regexp.MustCompile(`^从环境变量 (.+) 导入$`), "Imported from environment variable {0}"},
	{regexp.MustCompile(`^\+(\d+)天$`), "+{0} days"},
	{regexp.MustCompile(`^org=\(个人\)$`), "org=(personal)"},
	{regexp.MustCompile(`^(.+), (\d+)天, 到期 (.+)$`), "{0}, {1} days, expires {2}"},
	{regexp.MustCompile(`^延长 (\d+) 天，到期 (.+)$`), "Extended by {0} days, new expiry {1}"},
}
