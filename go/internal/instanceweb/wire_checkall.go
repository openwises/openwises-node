package instanceweb

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"time"
)

// CheckAll mirrors enforce.check_all, so no Python enforce runner is needed
// once cmd/instance runs it (-enforce-cutoff, default off):
//
//	_expire_due, _reassert_removed  -> usrDisconnect (the golden-tested port
//	                                   of enforce.disconnect: key removal,
//	                                   SSH lock, IDE stop, mark, audit, hook,
//	                                   mail; mark-then-lock with the worker)
//	_check_gateway_keys             -> checkGatewayKeys (repair through
//	                                   _put_key_back + users.apply_plan, stray
//	                                   key removal)
//	_expiring_notices               -> expiringPass, when expiring is true
//	                                   (-expiring-notices)
//	hooks.deliver_due               -> HooksDeliverDue
//	snapshot_usage                  -> usrSnapshotUsage
//
// Per-user failures are logged and the pass goes on, exactly where Python
// catches them; any other error ends the pass, like an exception escaping
// check_all (main() then logs "check failed: ...").
//
// RC7 replaces RC1-RC6's cutoff pass (Root's ops.Enforcer ExpireDue /
// ReassertRemoved) with this full port: the Enforcer had no IDE adapter
// wired (every user with an IDE record was refused) and no hook or mail
// step, so Python's runner was still needed.
func (a *App) CheckAll(ctx context.Context, logf func(string), expiring bool) error {
	if err := a.expireDue(ctx, logf); err != nil {
		return err
	}
	if err := a.reassertRemoved(ctx, logf); err != nil {
		return err
	}
	if err := a.checkGatewayKeys(ctx, logf); err != nil {
		return err
	}
	if expiring {
		if err := a.expiringPass(ctx, logf); err != nil {
			return err
		}
	}
	if _, err := a.HooksDeliverDue(ctx); err != nil {
		return err
	}
	// Seat expiry day 30 (seat_expiry.go), at most once an hour.
	if mode := a.SeatRetention; mode != SeatRetentionOff && a.seatRetentionDue() {
		if mode == "" {
			mode = SeatRetentionOn
		}
		if _, err := a.SeatRetentionPass(ctx, mode, logf); err != nil {
			logf("seat retention failed: " + err.Error())
		}
	}
	a.sharedWorkspacePass(ctx, logf)
	a.workspaceTrashPurgePass(ctx, logf)
	a.workspaceUsagePass(ctx, logf)
	return a.usrSnapshotUsage(ctx, logf, false)
}

func (a *App) expireDue(ctx context.Context, logf func(string)) error {
	due, err := usrRows(ctx, a.Store.DB, "SELECT id, username FROM users WHERE status='active' AND expires_at<=?", a.nowUnix())
	if err != nil {
		return err
	}
	for _, u := range due {
		name := pyStr(u["username"])
		if err := a.usrDisconnect(ctx, usrInt(u["id"]), "expired", "", "system"); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			logf(fmt.Sprintf("expire %s failed: %s", name, err.Error()))
			continue
		}
		logf("expired " + name)
	}
	return nil
}

func (a *App) reassertRemoved(ctx context.Context, logf func(string)) error {
	rows, err := usrRows(ctx, a.Store.DB, "SELECT u.id, u.username, u.status, u.reason FROM users u JOIN gateway_keys k ON k.user_id=u.id "+
		"WHERE u.status IN ('expired','suspended') AND k.key_id IS NOT NULL")
	if err != nil {
		return err
	}
	for _, u := range rows {
		name := pyStr(u["username"])
		if err := a.usrDisconnect(ctx, usrInt(u["id"]), pyStr(u["status"]), pyStr(u["reason"]), "system"); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			logf(fmt.Sprintf("remove key of %s failed: %s", name, err.Error()))
			continue
		}
		logf("removed leftover key of " + name)
	}
	return nil
}

// checkGatewayKeys mirrors enforce._check_gateway_keys.
func (a *App) checkGatewayKeys(ctx context.Context, logf func(string)) error {
	gw := a.usrGW()
	keys, err := gw.ListKeys(ctx)
	if err != nil {
		if usrIsGatewayErr(err) {
			logf("gateway unreachable: " + err.Error())
			return nil
		}
		return err
	}
	live := map[string]usrKeyRow{}
	for _, k := range keys {
		live[k.Name] = k
	}
	rows, err := usrRows(ctx, a.Store.DB, "SELECT u.id, u.username, u.status, k.key_id, k.key_name FROM users u "+
		"JOIN gateway_keys k ON k.user_id=u.id")
	if err != nil {
		return err
	}
	for _, r := range rows {
		k, ok := live[pyStr(r["key_name"])]
		status, name, uid := pyStr(r["status"]), pyStr(r["username"]), usrInt(r["id"])
		switch {
		case status == "active" && (!ok || r["key_id"] == nil || k.ID != pyStr(r["key_id"])):
			// the gateway lost it: put the same value back
			err := func() error {
				krow, err := usrRow(ctx, a.Store.DB, "SELECT * FROM gateway_keys WHERE user_id=?", uid)
				if err != nil {
					return err
				}
				if err := a.usrPutKeyBack(ctx, uid, krow); err != nil {
					return err
				}
				if err := a.usrApplyPlan(ctx, uid); err != nil {
					return err
				}
				return a.audit(ctx, nil, "system", "key.repair", name, "网关里缺少该 key，已按原值重建")
			}()
			if err != nil {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				logf(fmt.Sprintf("re-create key of %s failed: %s", name, err.Error()))
				continue
			}
			logf("re-created key of " + name)
		case (status == "expired" || status == "suspended") && ok:
			if err := gw.RemoveKey(ctx, k.ID); err != nil {
				if !usrIsGatewayErr(err) {
					return err
				}
				logf(fmt.Sprintf("remove stray key of %s failed: %s", name, err.Error()))
				continue
			}
			logf("removed stray key of " + name)
		}
	}
	return nil
}

// HooksDeliverDue mirrors hooks.deliver_due.
func (a *App) HooksDeliverDue(ctx context.Context) (int, error) {
	due, err := a.Store.Rows(ctx, "SELECT id FROM hook_jobs WHERE status='pending' AND next_at<=? ORDER BY id", a.nowUnix())
	if err != nil {
		return 0, err
	}
	for _, d := range due {
		if err := a.usrHookDeliver(ctx, usrInt(d["id"])); err != nil {
			return 0, err
		}
	}
	return len(due), nil
}

// RunCheckAll runs CheckAll once and then every interval (enforce --loop,
// 60 s). A failed pass is logged as "check failed: ..." and the loop goes
// on, as Python's main(). With the ops worker, account locks deferred by
// mark-then-lock are retried after each pass.
func RunCheckAll(ctx context.Context, a *App, interval time.Duration, expiring bool) {
	logf := func(m string) { a.logf("instance: enforce %s", m) }
	pass := func() {
		if err := a.CheckAll(ctx, logf, expiring); err != nil && !errors.Is(err, context.Canceled) {
			logf("check failed: " + err.Error())
		}
		if wireMarkThenLock(a) {
			if done, pending, err := RetryPendingLocks(ctx, a); err != nil && !errors.Is(err, context.Canceled) {
				a.logf("instance: deferred locks: %v", err)
			} else if done+pending > 0 {
				a.logf("instance: deferred locks: %d completed, %d still pending", done, pending)
			}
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

// expiringPass mirrors enforce._expiring_notices: mark every user in the
// window first (one transaction), then mail each one. The texts are the
// live Python ones (Root's ops.ExpiringNotifier adds an "OpenWises" brand
// the live instance does not send).
func (a *App) expiringPass(ctx context.Context, logf func(string)) error {
	const day = 86400
	t := a.nowUnix()
	var rows []map[string]any
	err := a.usrTx(ctx, func(c *sql.Conn) error {
		var err error
		rows, err = usrRows(ctx, c, "SELECT * FROM users WHERE status='active' AND expires_at>? AND expires_at<=? "+
			"AND notified_expiring_at IS NULL", t, t+int64(a.Settings.ExpiringNoticeDays)*day)
		if err != nil {
			return err
		}
		for _, u := range rows {
			if _, err := c.ExecContext(ctx, "UPDATE users SET notified_expiring_at=? WHERE id=?", t, u["id"]); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	for _, u := range rows {
		days := int64(math.RoundToEven(float64(usrInt(u["expires_at"])-t) / day))
		if days < 1 {
			days = 1
		}
		name := pyStr(u["username"])
		var subject, text string
		if code := a.mailLang(ctx, u); code != "zh" {
			subject = mailf(code, "Your AI API account is about to expire")
			text = mailf(code, "{user}, hello:\n\nYour account will expire in about {days} day(s). After expiry the key stops working; to renew, please contact the admin.\n\n",
				"user", name, "days", fmt.Sprint(days)) + a.usrPortalURL() + "\n"
		} else {
			subject = "你的 AI 接口账户即将到期"
			text = fmt.Sprintf("%s，你好：\n\n你的账户将在约 %d 天后到期。到期后 key 会停止使用，续期请联系管理员。\n\n%s\n",
				name, days, a.usrPortalURL())
		}
		if err := a.usrNotify(ctx, u, subject, text); err != nil {
			return err
		}
		logf("expiring notice to " + name)
	}
	return nil
}
