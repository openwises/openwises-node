package instanceweb

import "context"

// TODO(instanceweb-admin-users): admin user lifecycle with billing
// (pilot node web.py/users.py/payments.py, 2026-11-08 user-delete change) is
// outside slice 1. What slice 1 already enforces for tombstoned users
// (status='deleted'): the portal session check (portalUser) and both
// password-login lookups (username and e-mail) reject them; OAuth cannot
// match them because a tombstone has no e-mail or password hash.
//
// Still to port with the admin pages (/admin, /admin/users/{uid},
// /admin/users/{uid}/{action}, /admin/usage, /admin/status):
//   - delete: with payment history -> stop Stripe renewals first (abort,
//     user untouched, if the provider does not confirm), cancel
//     'creating'/'checkout' orders, keep paid orders, NULL the gateway
//     key_id, tombstone the row (status='deleted', username
//     deleted-<id>-<ts>, email/password_hash/ssh_pubkey cleared,
//     reason='deleted'); without billing -> hard DELETE.
//   - suspend: pause live renewals and remember them in kv
//     pay_paused_<uid>; restore: resume exactly those still live.
//     Per-item persistence is required (payments.py sha 6173d252):
//     pause writes each subscription id to pay_paused_<uid> right after
//     its provider stop is confirmed (stop_renewals on_stopped callback),
//     and resume removes each id as soon as it is handled, so a failure
//     partway never loses progress. Regression tests:
//     test_user_lifecycle_billing.py.
//   - tombstones excluded from the admin list, usage list, user count,
//     the detail page and every /admin/users/{uid}/{action}.
//
// UserLifecycle is the seam the admin slice implements; RenewalControl is
// the payments side (payments.stop_renewals / pause_renewals /
// resume_renewals / has_orders) it needs.
type UserLifecycle interface {
	Delete(ctx context.Context, uid int64, actor string) (billed bool, err error)
	Suspend(ctx context.Context, uid int64, actor string) (renewalsPaused bool, err error)
	Restore(ctx context.Context, uid int64, actor string) (renewalsResumed bool, err error)
}

// RenewalControl mirrors the payments.py renewal helpers.
type RenewalControl interface {
	// onStopped runs after each confirmed provider stop (may be nil).
	StopRenewals(ctx context.Context, uid int64, actor, why string, onStopped func(subID string) error) ([]string, error)
	PauseRenewals(ctx context.Context, uid int64, actor string) ([]string, error)
	ResumeRenewals(ctx context.Context, uid int64, actor string) ([]string, error)
	HasOrders(ctx context.Context, uid int64) (bool, error)
}
