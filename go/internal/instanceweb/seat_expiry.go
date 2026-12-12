package instanceweb

// seat_expiry.go — seat expiry handling, node side (owner 2026-11-12,
// centre seatcheckout/lifecycle.go):
//
//   - Grace: a centre grant with price_minor 0 is a grace period after a
//     failed renewal payment (the only shape the agent relays). It keeps
//     the seat's user working until period_end (= grace end) and records
//     the grace end (market_seat_life) for the portal notice; nothing is
//     billed.
//   - No gap at a renewal: a grant of a seat that renews is applied up to
//     the period end + RenewalWaitSeconds (Stripe charges about an hour
//     after the period ends); a cancel_renewal clamps the access back to
//     the paid end.
//   - Expiry: unchanged (expireDue at users.expires_at: key out of the
//     gateway, Linux account locked, IDE stopped). A refund / lost
//     dispute (revoke) now disconnects at once, reason "refunded".
//   - Renewal within the retention: a grant for an expired user (same
//     plan, not refunded) restores it first — same key, same files, no
//     reconnect; a new main-site seat of the same buyer on this node
//     re-binds that buyer's expired user (market.go marketRelink).
//   - Day 30: SeatRetentionPass deletes the workspace (Linux account and
//     home, through the root worker's "delete" action, which re-checks
//     the rule itself) and tombstones the user. Main-site seat users
//     (mk_*) only; idempotent, logged and audited, with a dry-run mode
//     (-seat-retention dry-run).
//   - The proxy refuses an expired key with 「套餐已到期，请续费」 and the
//     main-site renew URL (kv seat_renew_url, written here).

import (
	"context"
	"database/sql"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
)

// Timing.
const (
	SeatRetentionSeconds = 30 * 86400
	RenewalWaitSeconds   = 6 * 3600
	seatRetentionEvery   = 3600
)

// Seat retention modes (-seat-retention).
const (
	SeatRetentionOn     = "on"
	SeatRetentionDryRun = "dry-run"
	SeatRetentionOff    = "off"
)

var marketUserNameRe = regexp.MustCompile(`^mk_[0-9a-f]{12}$`)

// KVSeatRenewURL is where the proxy reads the renew URL.
const KVSeatRenewURL = "seat_renew_url"

const marketSeatLifeSchema = `CREATE TABLE IF NOT EXISTS market_seat_life(seat_ref TEXT PRIMARY KEY,user_id INTEGER NOT NULL,
grace_until INTEGER NOT NULL DEFAULT 0,updated_at INTEGER NOT NULL)`

func init() {
	NodeTables = append(NodeTables, [2]string{"market_seat_life", marketSeatLifeSchema})
}

// seatLifeTable creates market_seat_life on first use (a grace
// delivery), as marketTables does; EnsureNodeTables creates it at start.
func (a *App) seatLifeTable(ctx context.Context) error {
	_, err := a.Store.DB.ExecContext(ctx, marketSeatLifeSchema)
	return err
}

func noSuchTable(err error) bool { return err != nil && strings.Contains(err.Error(), "no such table") }

// seatRenewing reports whether the platform seat still auto-renews.
func seatRenewing(ctx context.Context, conn *sql.Conn, seat string) (bool, error) {
	row, err := connRow(ctx, conn, "SELECT state,cancel_at_period_end FROM payment_subscriptions WHERE id=? AND customer_id='platform'", seat)
	if err != nil || row == nil {
		return false, err
	}
	cape, _ := toInt64(row["cancel_at_period_end"])
	return pyStr(row["state"]) == "active" && cape == 0, nil
}

// applyPlatformGrace applies a zero-price grant (grace period).
func (a *App) applyPlatformGrace(ctx context.Context, o PlatformOrder, uid int64) (string, error) {
	now := a.nowUnix()
	if o.PeriodEnd <= now || o.PeriodEnd > now+30*86400 {
		return "rejected", nil
	}
	if err := a.seatLifeTable(ctx); err != nil {
		return "", err
	}
	state, revive := "", false
	err := a.Store.withTx(ctx, func(conn *sql.Conn) error {
		sub, err := connRow(ctx, conn, "SELECT state,customer_id,user_id FROM payment_subscriptions WHERE id=?", o.SeatRef)
		if err != nil {
			return err
		}
		if sub == nil || pyStr(sub["customer_id"]) != "platform" || pyStr(sub["state"]) == "revoked" {
			state = "rejected"
			return nil
		}
		life, err := connRow(ctx, conn, "SELECT grace_until FROM market_seat_life WHERE seat_ref=?", o.SeatRef)
		if err != nil {
			return err
		}
		if life != nil {
			if g, _ := toInt64(life["grace_until"]); g >= o.PeriodEnd {
				state = "duplicate"
				return nil
			}
		}
		u, err := connRow(ctx, conn, "SELECT status,reason FROM users WHERE id=?", uid)
		if err != nil {
			return err
		}
		if u == nil || pyStr(u["status"]) == "deleted" || pyStr(u["status"]) == "invited" {
			state = "rejected"
			return nil
		}
		if _, err := conn.ExecContext(ctx, "UPDATE users SET expires_at=? WHERE id=? AND (expires_at IS NULL OR expires_at<?)", o.PeriodEnd, uid, o.PeriodEnd); err != nil {
			return err
		}
		if _, err := conn.ExecContext(ctx, "INSERT INTO market_seat_life(seat_ref,user_id,grace_until,updated_at) VALUES(?,?,?,?) ON CONFLICT(seat_ref) DO UPDATE SET grace_until=excluded.grace_until,user_id=excluded.user_id,updated_at=excluded.updated_at",
			o.SeatRef, uid, o.PeriodEnd, now); err != nil {
			return err
		}
		revive = pyStr(u["status"]) == "expired" && !seatEndedForGood(pyStr(u["reason"]))
		state = "applied"
		return a.audit(ctx, conn, "platform-checkout", "payment.platform_grace", o.SeatRef,
			"renewal payment failed; service kept until "+time.Unix(o.PeriodEnd, 0).UTC().Format("2006-01-02 15:04")+" UTC while the payment is retried")
	})
	if err != nil || state != "applied" || !revive {
		return state, err
	}
	// Expired in the short gap before the failure was reported.
	if err := a.usrRestore(ctx, uid, "platform-checkout"); err != nil {
		return "", err
	}
	return state, nil
}

// reviveForGrant restores an expired user before a paid grant is
// settled (renewal within the retention: same key, same files). It is a
// no-op for an already settled delivery, another plan, a refunded or
// suspended user or a deleted one.
func (a *App) reviveForGrant(ctx context.Context, o PlatformOrder, order map[string]any) error {
	now := a.nowUnix()
	if o.PeriodEnd <= now || o.PeriodEnd >= now+400*86400 {
		return nil
	}
	done, err := a.Store.Row(ctx, "SELECT 1 FROM payment_receipts WHERE provider='platform' AND receipt_id=?", o.OrderRef)
	if err != nil || done != nil {
		return err
	}
	uid, _ := toInt64(order["user_id"])
	u, err := a.Store.Row(ctx, "SELECT status,reason,plan_id,expires_at FROM users WHERE id=?", uid)
	if err != nil || u == nil {
		return err
	}
	if pyStr(u["status"]) != "expired" || seatEndedForGood(pyStr(u["reason"])) || !pyEq(u["plan_id"], order["plan_id"]) {
		return nil
	}
	if exp, _ := toInt64(u["expires_at"]); exp+SeatRetentionSeconds <= now {
		return nil // past the retention: the workspace may be gone
	}
	if _, err := a.Store.DB.ExecContext(ctx, "UPDATE users SET expires_at=? WHERE id=?", o.PeriodEnd, uid); err != nil {
		return err
	}
	if err := a.usrRestore(ctx, uid, "platform-checkout"); err != nil {
		return err
	}
	return a.audit(ctx, nil, "platform-checkout", "payment.platform_restored", o.SeatRef, "renewed within the 30-day retention; same key and files")
}

// clearGrace ends the recorded grace period of a seat (paid grant).
func (a *App) clearGrace(ctx context.Context, seat string) {
	_, _ = a.Store.DB.ExecContext(ctx, "UPDATE market_seat_life SET grace_until=0,updated_at=? WHERE seat_ref=?", a.nowUnix(), seat)
}

// grantEnd is the access end a paid grant sets: the period end, plus
// RenewalWaitSeconds while the seat renews (no gap before the renewal
// charge is reported).
func (a *App) grantEnd(ctx context.Context, o PlatformOrder) int64 {
	end := o.PeriodEnd
	renewing := false
	_ = a.Store.withTx(ctx, func(conn *sql.Conn) error {
		var err error
		renewing, err = seatRenewing(ctx, conn, o.SeatRef)
		return err
	})
	if renewing {
		end += RenewalWaitSeconds
	}
	return end
}

// clampOnCancel: a stopped renewal ends at the paid end (or the grace
// end) instead of the renewal wait.
func clampOnCancel(ctx context.Context, conn *sql.Conn, o PlatformOrder, uid, now int64) error {
	if o.PeriodEnd <= now {
		return nil
	}
	end := o.PeriodEnd
	row, err := connRow(ctx, conn, "SELECT grace_until FROM market_seat_life WHERE seat_ref=?", o.SeatRef)
	if err != nil && !noSuchTable(err) {
		return err
	}
	if row != nil {
		if g, _ := toInt64(row["grace_until"]); g > end {
			end = g
		}
	}
	_, err = conn.ExecContext(ctx, "UPDATE users SET expires_at=? WHERE id=? AND expires_at>? AND expires_at<=?", end, uid, end, end+RenewalWaitSeconds)
	return err
}

// ---------------------------------------------------------------- renew URL

// SeatRenewURL is the main-site page where this node's plans are bought
// again ("" until the node config named the centre).
func (a *App) SeatRenewURL(ctx context.Context) string {
	center, ok, err := a.Store.KVGet(ctx, kvNodeSSOCenter)
	if err != nil || !ok || center == "" {
		return ""
	}
	u, err := url.Parse(strings.TrimSpace(a.Settings.BaseURL))
	if err != nil || u.Hostname() == "" {
		return ""
	}
	return strings.TrimRight(center, "/") + "/network/node/" + u.Hostname()
}

// writeSeatRenewURL keeps kv seat_renew_url current for the proxy.
func (a *App) writeSeatRenewURL(ctx context.Context) error {
	want := a.SeatRenewURL(ctx)
	if want == "" {
		return nil
	}
	cur, ok, err := a.Store.KVGet(ctx, KVSeatRenewURL)
	if err != nil || (ok && cur == want) {
		return err
	}
	return a.Store.KVSet(ctx, KVSeatRenewURL, want, a.nowUnix())
}

// ---------------------------------------------------------------- portal

// seatNotice returns the portal notices of user u: grace (shown as the
// page notice) or expired (shown instead of the key). Main-site and
// platform seats only.
func (a *App) seatNotice(ctx context.Context, u map[string]any, en bool) (grace, ended string) {
	uid, _ := toInt64(u["id"])
	now := a.nowUnix()
	t := func(zh, e string) string {
		if en {
			return e
		}
		return zh
	}
	day := func(ts int64) string { return time.Unix(ts, 0).UTC().Format("2006-01-02") }
	renew := a.SeatRenewURL(ctx)
	switch pyStr(u["status"]) {
	case "active":
		row, err := a.Store.Row(ctx, "SELECT MAX(grace_until) AS g FROM market_seat_life WHERE user_id=?", uid)
		if err != nil || row == nil {
			return "", ""
		}
		if g, _ := toInt64(row["g"]); g > now {
			grace = t("续费失败，请更新付款方式。服务保留到 ", "Renewal failed; please update your payment method. Service kept until ") + day(g) + t("。", ".")
			if c, ok, _ := a.Store.KVGet(ctx, kvNodeSSOCenter); ok && c != "" {
				grace += " " + strings.TrimRight(c, "/") + "/account/subscriptions"
			}
		}
	case "expired":
		seat, err := a.Store.Row(ctx, "SELECT 1 FROM payment_subscriptions WHERE user_id=? AND customer_id='platform' LIMIT 1", uid)
		if err != nil || seat == nil {
			return "", ""
		}
		exp, _ := toInt64(u["expires_at"])
		ended = t("套餐已到期，请续费。", "Your plan has expired, please renew. ")
		switch pyStr(u["reason"]) {
		case "refunded":
			ended = t("订阅已退款，服务已停止。", "This subscription was refunded; the service has stopped. ")
		case "revoked":
			ended = t("订阅已结束，服务已停止。", "This subscription has ended; the service has stopped. ")
		}
		ended += t("工作区文件保留到 ", "Workspace files are kept until ") + day(exp+SeatRetentionSeconds) + t("，之后删除。", ", then deleted.")
		if renew != "" && !seatEndedForGood(pyStr(u["reason"])) {
			ended += t(" 续费：", " Renew: ") + renew
		}
	}
	return grace, ended
}

// ---------------------------------------------------------------- day 30

// SeatRetentionStep is one deletion the pass made or would make.
type SeatRetentionStep struct {
	UserID   int64
	Username string
	State    string // would_delete | deleted | failed
}

var seatRetentionLast sync.Map // *App -> int64 (last run)

// SeatRetentionPass deletes the workspace and account of main-site seat
// users whose 30-day retention after expiry has ended. mode: on |
// dry-run | off. Each user is deleted at most once (the tombstone ends
// the selection); a failed delete is retried on a later pass.
func (a *App) SeatRetentionPass(ctx context.Context, mode string, logf func(string)) ([]SeatRetentionStep, error) {
	if mode != SeatRetentionOn && mode != SeatRetentionDryRun {
		return nil, nil
	}
	if err := marketTables(ctx, a.Store.DB); err != nil {
		return nil, err
	}
	now := a.nowUnix()
	rows, err := usrRows(ctx, a.Store.DB, "SELECT DISTINCT u.id,u.username,u.expires_at FROM users u JOIN market_seats m ON m.user_id=u.id "+
		"WHERE u.status='expired' AND u.expires_at IS NOT NULL AND u.expires_at<=? AND u.username LIKE 'mk\\_%' ESCAPE '\\' ORDER BY u.id",
		now-SeatRetentionSeconds)
	if err != nil {
		return nil, err
	}
	var out []SeatRetentionStep
	for _, r := range rows {
		uid, name := usrInt(r["id"]), pyStr(r["username"])
		exp := usrInt(r["expires_at"])
		if !marketUserNameRe.MatchString(name) {
			continue
		}
		step := SeatRetentionStep{UserID: uid, Username: name}
		when := time.Unix(exp, 0).UTC().Format("2006-01-02")
		if mode == SeatRetentionDryRun {
			step.State = "would_delete"
			logf("seat retention (dry run): would delete the workspace and account of " + name + " (expired " + when + ")")
			out = append(out, step)
			continue
		}
		// The root worker deletes the Linux account and home first; the
		// user row is tombstoned only after that succeeded.
		if err := a.usrHost().DeleteSystemUser(ctx, name); err != nil {
			step.State = "failed"
			logf("seat retention: deleting the workspace of " + name + " failed: " + err.Error())
			out = append(out, step)
			continue
		}
		// Renewals of platform seats are the centre's (it cancels at day
		// 30); keep the merchant path out of the delete.
		if _, err := a.Store.DB.ExecContext(ctx, "UPDATE payment_subscriptions SET state=CASE WHEN state='revoked' THEN state ELSE 'canceled' END,cancel_at_period_end=1,updated_at=? WHERE user_id=? AND customer_id='platform'", now, uid); err != nil {
			return out, err
		}
		if _, err := a.usrDeleteUser(ctx, uid, "seat-retention"); err != nil {
			step.State = "failed"
			logf("seat retention: removing user " + name + " failed: " + err.Error())
			out = append(out, step)
			continue
		}
		_, _ = a.Store.DB.ExecContext(ctx, "DELETE FROM market_seat_life WHERE user_id=?", uid)
		if err := a.audit(ctx, nil, "seat-retention", "seat.workspace_deleted", name, "30 days after expiry ("+when+"); workspace files and account deleted"); err != nil {
			return out, err
		}
		step.State = "deleted"
		logf("seat retention: deleted the workspace and account of " + name + " (expired " + when + ")")
		out = append(out, step)
	}
	return out, nil
}

// seatRetentionDue rate-limits the pass to once per seatRetentionEvery.
func (a *App) seatRetentionDue() bool {
	now := a.nowUnix()
	if v, ok := seatRetentionLast.Load(a); ok && now-v.(int64) < seatRetentionEvery {
		return false
	}
	seatRetentionLast.Store(a, now)
	return true
}

// marketRelink binds a new main-site seat to the same buyer's expired
// user when that user is still inside the 30-day retention, was not
// refunded and its plan uses the same model group (so the account,
// key and files fit). It returns the user id (0 = provision a new one).
func (a *App) marketRelink(ctx context.Context, o PlatformOrder, planID int64) (int64, error) {
	if o.Kind != "grant" || o.Market == nil || !marketSecretRe.MatchString(o.Market.Secret) || o.PriceMinor == 0 {
		return 0, nil
	}
	newPlan, err := usrGetPlan(ctx, a.Store.DB, planID)
	if err != nil || newPlan == nil {
		return 0, err
	}
	now := a.nowUnix()
	rows, err := usrRows(ctx, a.Store.DB, "SELECT m.user_id,u.status,u.reason,u.expires_at,u.plan_id,u.username FROM market_seats m JOIN users u ON u.id=m.user_id "+
		"WHERE m.buyer_ref=? AND m.seat_ref<>? ORDER BY m.created_at DESC", o.BuyerRef, o.SeatRef)
	if err != nil {
		return 0, err
	}
	for _, r := range rows {
		uid := usrInt(r["user_id"])
		if pyStr(r["status"]) != "expired" || seatEndedForGood(pyStr(r["reason"])) || usrInt(r["expires_at"])+SeatRetentionSeconds <= now {
			continue
		}
		oldPlan, err := usrGetPlan(ctx, a.Store.DB, usrInt(r["plan_id"]))
		if err != nil {
			return 0, err
		}
		if oldPlan == nil {
			continue
		}
		g1, s1 := marketGroup(pyStr(oldPlan["models"]))
		g2, s2 := marketGroup(pyStr(newPlan["models"]))
		if g1 != g2 || s1 != s2 {
			continue
		}
		if _, err := a.Store.DB.ExecContext(ctx, "UPDATE users SET plan_id=? WHERE id=? AND status='expired'", planID, uid); err != nil {
			return 0, err
		}
		if _, err := a.Store.DB.ExecContext(ctx, "INSERT INTO market_seats(seat_ref,buyer_ref,user_id,secret,created_at) VALUES(?,?,?,?,?)",
			o.SeatRef, o.BuyerRef, uid, o.Market.Secret, now); err != nil {
			return 0, err
		}
		_ = a.sharedWorkspaceAttach(ctx, uid, pyStr(r["username"]))
		return uid, a.audit(ctx, nil, "platform-market", "market.seat_relinked", pyStr(r["username"]),
			"renewed by a new main-site seat "+o.SeatRef+" within the 30-day retention; same key and files")
	}
	return 0, nil
}
