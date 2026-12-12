package instanceweb

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
)

// Port of the parts of platform/app/enforce.py the admin user pages call:
// disconnect / suspend, restore (with _put_key_back), the mail notices and
// snapshot_usage (/admin/usage/refresh). The periodic check_all loop is not
// part of the web service.

var usrStatusText = map[string]string{"expired": "已到期", "suspended": "已暂停"}

func usrULang(u map[string]any) string {
	if l := pyStr(u["lang"]); l != "" {
		return l
	}
	return "zh"
}

// usrMail mirrors mailer.send through App.Mail (nil: not wired).
func (a *App) usrMail(ctx context.Context, to, subject, text string) (bool, string) {
	if a.Mail == nil {
		return false, "mail is not wired"
	}
	return a.Mail.Send(ctx, to, subject, text, "")
}

// usrNotify mirrors enforce._notify.
func (a *App) usrNotify(ctx context.Context, user map[string]any, subject, text string) error {
	if !truthy(user["email"]) {
		return nil
	}
	ok, errText := a.usrMail(ctx, pyStr(user["email"]), subject, text)
	if ok || errText != "" {
		action, detail := "mail.failed", errText
		if ok {
			action = "mail.sent"
		}
		if detail == "" {
			detail = subject
		}
		return a.audit(ctx, nil, "system", action, pyStr(user["username"]), detail)
	}
	return nil
}

func (a *App) usrPortalURL() string { return a.Settings.BaseURL + "/portal" }

// usrGetIDE mirrors ide.get_ide.
func (a *App) usrGetIDE(ctx context.Context, uid any) (map[string]any, error) {
	return usrRow(ctx, a.Store.DB, "SELECT * FROM ide_access WHERE user_id=?", uid)
}

// usrDisconnect mirrors enforce.disconnect.
func (a *App) usrDisconnect(ctx context.Context, uid int64, status, reason, actor string) error {
	db := a.Store.DB
	u, err := a.usrGetUser(ctx, db, uid)
	if err != nil {
		return err
	}
	k, err := usrRow(ctx, db, "SELECT key_id FROM gateway_keys WHERE user_id=?", uid)
	if err != nil {
		return err
	}
	plan, err := usrRow(ctx, db, "SELECT ssh_access FROM plans WHERE id=?", u["plan_id"])
	if err != nil {
		return err
	}
	if pyStr(u["status"]) == "invited" {
		return userErr("用户还没激活")
	}
	was := pyStr(u["status"])
	username := pyStr(u["username"])
	removedErr := ""
	if k != nil && truthy(k["key_id"]) {
		if err := a.usrGW().RemoveKey(ctx, pyStr(k["key_id"])); err != nil {
			if !usrIsGatewayErr(err) {
				return err
			}
			removedErr = err.Error()
		} else if _, err := db.ExecContext(ctx, "UPDATE gateway_keys SET key_id=NULL, updated_at=? WHERE user_id=?", a.nowUnix(), uid); err != nil {
			return err
		}
	}
	host := a.usrHost()
	sshErr := ""
	// A user-level SSH grant counts too (seat buyers may have it without the plan flag).
	sshNeeded := effectiveSSH(u, plan)
	// With the ops worker enabled the lock runs after the status is
	// committed (the worker only locks accounts already marked inactive);
	// otherwise Python's order (lock, then mark) is kept.
	markThenLock := wireMarkThenLock(a)
	if sshNeeded && !markThenLock {
		if err := host.LockUser(ctx, username); err != nil {
			sshErr = err.Error()
		}
	}
	if row, err := a.usrGetIDE(ctx, uid); err != nil {
		return err
	} else if row != nil {
		if err := host.StopIDE(ctx, username); err != nil {
			if sshErr != "" {
				sshErr += " · "
			}
			sshErr += "IDE 停止失败：" + err.Error()
		}
	}
	var job int64
	err = a.usrTx(ctx, func(c *sql.Conn) error {
		if _, err := c.ExecContext(ctx, "UPDATE users SET status=?, reason=? WHERE id=?", status, reason, uid); err != nil {
			return err
		}
		if was == "active" || was != status {
			detail := reason
			if removedErr != "" {
				detail += " · 删除 key 失败，将重试：" + removedErr
			}
			if sshErr != "" {
				detail += " · SSH 中断失败：" + sshErr
			}
			action := "user.suspend"
			if status == "expired" {
				action = "user.expire"
			}
			if err := a.audit(ctx, c, actor, action, username, detail); err != nil {
				return err
			}
		}
		if was == "active" {
			fresh, err := a.usrGetUser(ctx, c, uid)
			if err != nil {
				return err
			}
			why := reason
			if why == "" {
				why = "管理员暂停"
				if status == "expired" {
					why = "到期"
				}
			}
			job, err = a.usrHookEnqueue(ctx, c, "user.suspended", fresh, why)
			return err
		}
		return nil
	})
	if err != nil {
		return err
	}
	if sshNeeded && markThenLock {
		if err := a.wireLockAfterMark(ctx, uid, username, actor); err != nil {
			return err
		}
	}
	if job != 0 {
		if err := a.usrHookDeliver(ctx, job); err != nil {
			return err
		}
	}
	if was == "active" {
		var subject, text string
		if code := a.mailLang(ctx, u); code != "zh" {
			word := map[string]string{"expired": mailf(code, "expired"), "suspended": mailf(code, "suspended")}[status]
			subject = mailf(code, "Your AI API account has been {status}", "status", word)
			text = mailf(code, "{user}, hello:\n\nYour account has been {status} and the key has been disabled.", "user", username, "status", word)
			if reason != "" {
				text += mailf(code, "\nReason: {reason}", "reason", reason)
			}
			text += mailf(code, "\n\nTo renew or restore it, please contact the admin. After renewal the same key works again — no reconfiguration needed.\n\n") +
				a.usrPortalURL() + "\n"
		} else {
			word := usrStatusText[status]
			subject = "你的 AI 接口账户" + word
			text = username + "，你好：\n\n你的账户" + word + "，key 已停止使用。"
			if reason != "" {
				text += "\n原因：" + reason
			}
			text += "\n\n如需续期或恢复，请联系管理员。续期后原 key 可直接继续使用，无需重新配置。\n\n" + a.usrPortalURL() + "\n"
		}
		if err := a.usrNotify(ctx, u, subject, text); err != nil {
			return err
		}
	}
	if removedErr != "" {
		return usrGatewayErr(removedErr)
	}
	return nil
}

// usrSuspend mirrors enforce.suspend.
func (a *App) usrSuspend(ctx context.Context, uid int64, reason, actor string) error {
	return a.usrDisconnect(ctx, uid, "suspended", reason, actor)
}

// usrRestore mirrors enforce.restore.
func (a *App) usrRestore(ctx context.Context, uid int64, actor string) error {
	db := a.Store.DB
	u, err := a.usrGetUser(ctx, db, uid)
	if err != nil {
		return err
	}
	k, err := usrRow(ctx, db, "SELECT * FROM gateway_keys WHERE user_id=?", uid)
	if err != nil {
		return err
	}
	plan, err := usrRow(ctx, db, "SELECT ssh_access FROM plans WHERE id=?", u["plan_id"])
	if err != nil {
		return err
	}
	if pyStr(u["status"]) == "invited" || k == nil {
		return userErr("用户还没激活")
	}
	if usrInt(u["expires_at"]) <= a.nowUnix() {
		return userErr("授权已过期，请先续期")
	}
	was := pyStr(u["status"])
	username := pyStr(u["username"])
	if !truthy(k["key_id"]) {
		if err := a.usrPutKeyBack(ctx, uid, k); err != nil {
			return err
		}
	}
	host := a.usrHost()
	if effectiveSSH(u, plan) {
		if err := host.UnlockUser(ctx, username, pyStr(u["ssh_pubkey"])); err != nil {
			if err := a.audit(ctx, nil, actor, "user.restore.ssh_failed", username, err.Error()); err != nil {
				return err
			}
		}
	}
	if row, err := a.usrGetIDE(ctx, uid); err != nil {
		return err
	} else if row != nil {
		if err := host.StartIDE(ctx, username); err != nil {
			if err := a.audit(ctx, nil, actor, "user.restore.ide_failed", username, err.Error()); err != nil {
				return err
			}
		}
	}
	if _, err := db.ExecContext(ctx, "UPDATE users SET status='active', reason='' WHERE id=?", uid); err != nil {
		return err
	}
	if err := a.usrApplyPlan(ctx, uid); err != nil {
		return err
	}
	var job int64
	err = a.usrTx(ctx, func(c *sql.Conn) error {
		if was == "active" {
			return nil
		}
		if err := a.audit(ctx, c, actor, "user.restore", username, ""); err != nil {
			return err
		}
		fresh, err := a.usrGetUser(ctx, c, uid)
		if err != nil {
			return err
		}
		job, err = a.usrHookEnqueue(ctx, c, "user.restored", fresh, "")
		return err
	})
	if err != nil {
		return err
	}
	if job != 0 {
		if err := a.usrHookDeliver(ctx, job); err != nil {
			return err
		}
	}
	if was != "active" {
		if code := a.mailLang(ctx, u); code != "zh" {
			return a.usrNotify(ctx, u, mailf(code, "Your AI API account has been restored"),
				mailf(code, "{user}, hello:\n\nYour account has been restored; your original key works again.\n\n", "user", username)+a.usrPortalURL()+"\n")
		}
		return a.usrNotify(ctx, u, "你的 AI 接口账户已恢复",
			username+"，你好：\n\n你的账户已恢复，原来的 key 可以直接继续使用。\n\n"+a.usrPortalURL()+"\n")
	}
	return nil
}

// usrPutKeyBack mirrors enforce._put_key_back.
func (a *App) usrPutKeyBack(ctx context.Context, uid int64, k map[string]any) error {
	gw := a.usrGW()
	name := pyStr(k["key_name"])
	stale, err := gw.FindKey(ctx, name)
	if err != nil {
		return err
	}
	if stale != nil {
		if err := gw.RemoveKey(ctx, stale.ID); err != nil {
			return err
		}
	}
	blob, _ := k["secret_enc"].([]byte)
	if s, ok := k["secret_enc"].(string); ok {
		blob = []byte(s)
	}
	secret, err := a.Store.Decrypt(blob)
	if err != nil {
		return err
	}
	keyID, _, err := gw.AddKey(ctx, name, secret)
	if err != nil {
		return err
	}
	_, err = a.Store.DB.ExecContext(ctx, "UPDATE gateway_keys SET key_id=?, updated_at=? WHERE user_id=?", keyID, a.nowUnix(), uid)
	return err
}

const usrUsageEvery = 3600

// usrSnapshotUsage mirrors enforce.snapshot_usage.
func (a *App) usrSnapshotUsage(ctx context.Context, logf func(string), force bool) error {
	t := a.nowUnix()
	rows, err := usrRows(ctx, a.Store.DB,
		"SELECT u.id, u.username, k.key_id, (SELECT MAX(recorded_at) FROM usage_snapshots s WHERE s.user_id=u.id) AS last "+
			"FROM users u JOIN gateway_keys k ON k.user_id=u.id WHERE u.status='active' AND k.key_id IS NOT NULL")
	if err != nil {
		return err
	}
	for _, r := range rows {
		if !force && truthy(r["last"]) && t-usrInt(r["last"]) < usrUsageEvery {
			continue
		}
		lims, err := a.usrGW().Usage(ctx, pyStr(r["key_id"]))
		if err != nil {
			if !usrIsGatewayErr(err) {
				return err
			}
			logf(fmt.Sprintf("usage of %s failed: %s", pyStr(r["username"]), err.Error()))
			continue
		}
		err = a.usrTx(ctx, func(c *sql.Conn) error {
			for _, l := range lims {
				w := l.Period
				if w == "" {
					w = l.Window
				}
				if _, err := c.ExecContext(ctx, "INSERT INTO usage_snapshots (user_id, window, tokens_used, cost_used, recorded_at) "+
					"VALUES (?,?,?,?,?)", r["id"], w, l.TokensUsed, l.CostUsed, t); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			return err
		}
	}
	return nil
}

// usrIDEEligibility mirrors ide.eligibility_error (a read-only DB check).
func (a *App) usrIDEEligibility(ctx context.Context, uid any) (string, error) {
	db := a.Store.DB
	user, err := usrRow(ctx, db, "SELECT * FROM users WHERE id=?", uid)
	if err != nil {
		return "", err
	}
	if user == nil {
		return "用户不存在", nil
	}
	if pyStr(user["status"]) == "invited" {
		return "请先让用户通过邀请链接激活账号；激活后自动生成 API Key 并开通网页 IDE。", nil
	}
	if pyStr(user["status"]) != "active" || !truthy(user["expires_at"]) || usrInt(user["expires_at"]) <= a.nowUnix() {
		return "用户未处于有效激活状态，不能开通或启动网页 IDE。", nil
	}
	plan, err := usrRow(ctx, db, "SELECT * FROM plans WHERE id=?", user["plan_id"])
	if err != nil {
		return "", err
	}
	if !effectiveSSH(user, plan) {
		return "用户没有服务器权限，不能开通或启动网页 IDE。", nil
	}
	key, err := usrRow(ctx, db, "SELECT 1 FROM gateway_keys WHERE user_id=? AND key_id IS NOT NULL", uid)
	if err != nil {
		return "", err
	}
	if key == nil {
		return "用户缺少有效网关 Key，请先检查激活状态和网关配置。", nil
	}
	return "", nil
}

// usrSystemUsername mirrors provision.system_username.
func usrSystemUsername(username string) (string, error) {
	if !ideUsername.MatchString(username) || strings.HasSuffix(username, "\n") {
		return "", kindErr("ProvisionError", fmt.Sprintf("bad username %s", pyRepr(username)))
	}
	return "u_" + username, nil
}

// pyRepr is a minimal repr() for ASCII-ish strings.
func pyRepr(s string) string {
	if strings.Contains(s, "'") && !strings.Contains(s, `"`) {
		return `"` + s + `"`
	}
	return "'" + strings.ReplaceAll(strings.ReplaceAll(s, `\`, `\\`), "'", `\'`) + "'"
}
