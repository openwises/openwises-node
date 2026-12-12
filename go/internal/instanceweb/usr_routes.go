package instanceweb

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// HTTP handlers of the users-and-lifecycle area: /invite, /reset, the
// admin user list / detail / actions, plans, usage (+ CSV export) and
// registration approvals (web.py).

func init() {
	registerRoutes(
		route{methods("GET"), pattern("/invite/{token}"), (*App).usrInvitePage},
		route{methods("POST"), pattern("/invite/{token}"), (*App).usrInviteActivate},
		route{methods("GET"), exact("/admin"), (*App).usrAdminHome},
		route{methods("POST"), exact("/admin/users"), (*App).usrAdminCreateUser},
		route{methods("GET"), pattern("/admin/users/{uid}"), (*App).usrAdminUser},
		route{methods("POST"), pattern("/admin/users/{uid}/{action}"), (*App).usrAdminUserAction},
		route{methods("GET"), exact("/admin/plans"), (*App).usrAdminPlans},
		route{methods("POST"), exact("/admin/plans"), (*App).usrAdminPlanSave},
		route{methods("POST"), pattern("/admin/plans/{pid}/delete"), (*App).usrAdminPlanDelete},
		route{methods("GET"), exact("/admin/usage"), (*App).usrAdminUsage},
		route{methods("POST"), exact("/admin/usage/refresh"), (*App).usrAdminUsageRefresh},
		route{methods("GET"), exact("/admin/export.csv"), (*App).usrAdminExport},
		route{methods("GET"), exact("/admin/registrations"), (*App).usrAdminRegistrations},
		route{methods("POST"), pattern("/admin/registrations/{request_id}/approve"), (*App).usrAdminRegistrationApprove},
	)
}

// usrForm parses the request form with web._form's CSRF check.
func (a *App) usrFormOf(r *http.Request, sess *OMap) (usrForm, error) {
	f, err := a.form(r, sess)
	if err != nil {
		return nil, err
	}
	return usrForm(f), nil
}

func usrQuery(r *http.Request, k string) (string, bool) { return lastQuery(r.URL.Query(), k) }

// usrParamInt mirrors FastAPI's int parameter validation: the parsed
// value, or the 422 response it produces.
func usrParamInt(raw, where, name string) (int64, *response, error) {
	s := strings.Trim(raw, " \t\n\r\f\v")
	body := s
	if body != "" && (body[0] == '+' || body[0] == '-') {
		body = body[1:]
	}
	ok := body != ""
	for i := 0; ok && i < len(body); i++ {
		ok = body[i] >= '0' && body[i] <= '9'
	}
	if ok {
		n, err := strconv.ParseInt(s, 10, 64)
		if err != nil {
			return 0, nil, fmt.Errorf("instanceweb: %s %s out of range", where, name)
		}
		return n, nil, nil
	}
	item := NewOMap()
	item.Set("type", "int_parsing")
	item.Set("loc", []any{where, name})
	item.Set("msg", "Input should be a valid integer, unable to parse string as an integer")
	item.Set("input", raw)
	detail := NewOMap()
	detail.Set("detail", []any{item})
	return 0, jsonResponse(422, detail), nil
}

// usrErrKinds are the exceptions admin_user_action turns into "操作失败".
func usrActionErr(err error) bool {
	var ie *I18nError
	if errors.As(err, &ie) {
		switch ie.Kind {
		case "UserError", "GatewayError", "IdeError":
			return true
		}
	}
	return errors.Is(err, ErrGatewayUnavailable)
}

// ---------- invite / reset ----------

func (a *App) usrInvitePage(w http.ResponseWriter, r *http.Request, p map[string]string) (*response, error) {
	u, err := a.usrInviteUser(r.Context(), p["token"])
	if err != nil {
		return nil, err
	}
	sess := a.session(r)
	sess.SetDefault("csrf", a.Token(16))
	resp, err := a.render(r, "invite", sess, map[string]any{"user": u, "token": p["token"], "buyer_sso_label": a.ssoLoginLabel(r)})
	if err != nil {
		return nil, err
	}
	a.setSession(resp, sess)
	return resp, nil
}

func (a *App) usrSignedIn(ctx context.Context, uid int64) (*OMap, error) {
	u, err := usrRow(ctx, a.Store.DB, "SELECT password_hash FROM users WHERE id=?", uid)
	if err != nil {
		return nil, err
	}
	s := NewOMap()
	s.Set("role", "user")
	s.Set("uid", uid)
	s.Set("pw", last12(pyStr(u["password_hash"])))
	s.Set("csrf", a.Token(16))
	return s, nil
}

// ---------- admin: users ----------

func (a *App) usrAdminHome(w http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
	s, resp := a.needAdmin(r)
	if resp != nil {
		return resp, nil
	}
	c := r.Context()
	q, _ := usrQuery(r, "q")
	status, _ := usrQuery(r, "status")
	query := "SELECT u.*, p.name AS plan_name, " +
		"(SELECT MAX(recorded_at) FROM usage_snapshots WHERE user_id=u.id) AS usage_at FROM users u " +
		"LEFT JOIN plans p ON p.id=u.plan_id WHERE u.status!='deleted'"
	var args []any
	if q != "" {
		query += " AND (u.username LIKE ? OR u.email LIKE ?)"
		args = append(args, "%"+q+"%", "%"+q+"%")
	}
	if status != "" {
		query += " AND u.status=?"
		args = append(args, status)
	}
	rows, err := a.Store.Rows(c, query+" ORDER BY u.id DESC", args...)
	if err != nil {
		return nil, err
	}
	plans, err := a.Store.Rows(c, "SELECT * FROM plans ORDER BY id")
	if err != nil {
		return nil, err
	}
	latest, err := usrLatestUsage(c, a.Store.DB)
	if err != nil {
		return nil, err
	}
	alerts, err := usrHookAlerts(c, a.Store.DB)
	if err != nil {
		return nil, err
	}
	return a.render(r, "admin_users", s, map[string]any{"main_site_nodes": a.nodeMainSitePage(r), "rows": asList(rows), "plans": asList(plans), "latest": latest,
		"q": q, "status": status, "alerts": int64(len(alerts)), "ssh_enabled": a.Settings.SSHEnabled, "disk_full": a.WorkspaceDiskNearlyFull()})
}

// usrLatestUsage mirrors web._latest_usage ({user_id: rows}; keys are the
// decimal user id, as template lookups stringify keys).
func usrLatestUsage(ctx context.Context, c usrQ) (map[string]any, error) {
	rows, err := usrRows(ctx, c, "SELECT s.* FROM usage_snapshots s JOIN (SELECT user_id, MAX(recorded_at) m FROM usage_snapshots "+
		"GROUP BY user_id) x ON x.user_id=s.user_id AND x.m=s.recorded_at ORDER BY s.id")
	if err != nil {
		return nil, err
	}
	out := map[string]any{}
	for _, r := range rows {
		k := pyStr(r["user_id"])
		list, _ := out[k].([]any)
		out[k] = append(list, r)
	}
	return out, nil
}

func (a *App) usrAdminCreateUser(w http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
	s, resp := a.needAdmin(r)
	if resp != nil {
		return resp, nil
	}
	form, err := a.usrFormOf(r, s)
	if err != nil {
		return nil, err
	}
	c := r.Context()
	if pk := usrPyStrip(form.Str("pubkey")); pk != "" && a.Settings.SSHEnabled {
		if _, err := usrCleanPubkey(pk); err != nil {
			return a.redirect("/admin", s, "", a.tr(r, "SSH 公钥格式不对，应以 ssh-ed25519 / ssh-rsa / ecdsa 开头")), nil
		}
	}
	group := form.Str("ugroup")
	if group == "" {
		group = "all"
	}
	_, err = a.usrCreateUser(c, form.Str("username"), form.Str("email"), form.Str("plan_id"), form.Str("pubkey"), actorOf(s),
		group, form.Str("ssh_access") != "")
	if err != nil {
		if usrIsUserErr(err) {
			return a.redirect("/admin", s, "", a.emsgAny(r, err)), nil
		}
		return nil, err
	}
	uname := strings.ToLower(usrPyStrip(form.Str("username")))
	row, err := a.Store.Row(c, "SELECT id FROM users WHERE username=?", uname)
	if err != nil {
		return nil, err
	}
	if row != nil {
		return a.redirect(fmt.Sprintf("/admin/users/%s", pyStr(row["id"])), s,
			a.trf(r, "已创建用户。邀请链接在下方分享卡里，点「复制链接」即可发送（{days} 天内有效，只能用一次）",
				"days", strconv.FormatInt(a.usrInviteDays(), 10)), ""), nil
	}
	return a.redirect("/admin", s, a.tr(r, "已创建用户"), ""), nil
}

// usrTranslateAuditDetail mirrors i18n.translate_audit_detail.
func (a *App) usrTranslateAuditDetail(detail any, lang string) any {
	d, ok := detail.(string)
	if !ok || d == "" || lang != "en" {
		return detail
	}
	if hit, ok := a.Trans.tables["en"][d]; ok && hit != "" {
		return hit
	}
	for _, rule := range usrAuditRules {
		if m := rule.re.FindStringSubmatch(d); m != nil {
			out := rule.out
			for i, g := range m[1:] {
				out = strings.ReplaceAll(out, fmt.Sprintf("{%d}", i), g)
			}
			return out
		}
	}
	d = strings.ReplaceAll(d, "=套餐", "=plan")
	d = strings.ReplaceAll(d, " · 删除 key 失败，将重试：", " · Failed to delete the key, will retry: ")
	d = strings.ReplaceAll(d, " · SSH 中断失败：", " · Failed to disconnect SSH: ")
	d = strings.ReplaceAll(d, " · IDE 停止失败：", " · Failed to stop the IDE: ")
	return d
}

func (a *App) usrAdminUser(w http.ResponseWriter, r *http.Request, p map[string]string) (*response, error) {
	uid, bad, err := usrParamInt(p["uid"], "path", "uid")
	if bad != nil || err != nil {
		return bad, err
	}
	s, resp := a.needAdmin(r)
	if resp != nil {
		return resp, nil
	}
	c := r.Context()
	db := a.Store.DB
	u, err := usrRow(c, db, "SELECT u.*, p.name AS plan_name, p.ssh_access AS plan_ssh_access, "+
		"p.win5h_tokens AS p_win5h, p.win5h_cost AS p_win5h_cost, "+
		"p.day_tokens AS p_day, p.day_cost AS p_dcost, p.week_tokens AS p_week, p.week_cost AS p_wcost, "+
		"p.month_tokens AS p_month, p.month_cost AS p_mcost, p.concurrency AS p_conc "+
		"FROM users u LEFT JOIN plans p ON p.id=u.plan_id "+
		"WHERE u.id=?", uid)
	if err != nil {
		return nil, err
	}
	if u == nil || pyStr(u["status"]) == "deleted" {
		return a.redirect("/admin", s, "", a.tr(r, "用户不存在")), nil
	}
	k, err := usrRow(c, db, "SELECT * FROM gateway_keys WHERE user_id=?", uid)
	if err != nil {
		return nil, err
	}
	act, err := usrRow(c, db, "SELECT MIN(created_at) AS m FROM audit_log WHERE action='user.activate' AND target=?", u["username"])
	if err != nil {
		return nil, err
	}
	plans, err := usrRows(c, db, "SELECT * FROM plans ORDER BY id")
	if err != nil {
		return nil, err
	}
	logRows, err := usrRows(c, db, "SELECT * FROM audit_log WHERE target=? ORDER BY id DESC LIMIT 30", u["username"])
	if err != nil {
		return nil, err
	}
	jobs, err := usrRows(c, db, "SELECT * FROM hook_jobs WHERE user_id=? ORDER BY id DESC LIMIT 10", uid)
	if err != nil {
		return nil, err
	}
	revealed := ""
	if v, _ := usrQuery(r, "reveal"); v == "1" && k != nil {
		revealed, err = a.usrAdminRevealKey(c, uid, actorOf(s))
		if err != nil {
			if usrIsUserErr(err) {
				return a.redirect(fmt.Sprintf("/admin/users/%d", uid), s, "", a.emsgAny(r, err)), nil
			}
			return nil, err
		}
	}
	live, liveErr := []any{}, ""
	if k != nil && truthy(k["key_id"]) {
		rows, err := a.usrGW().Usage(c, pyStr(k["key_id"]))
		if err != nil {
			if !usrIsGatewayErr(err) {
				return nil, err
			}
			liveErr = err.Error()
		}
		for _, row := range rows {
			live = append(live, row.templateMap())
		}
	}
	inviteLink := ""
	if pyStr(u["status"]) == "invited" {
		row, err := usrRow(c, db, "SELECT token FROM invites WHERE user_id=? AND used_at IS NULL AND kind='invite' "+
			"AND expires_at>? ORDER BY expires_at DESC LIMIT 1", uid, a.nowUnix())
		if err != nil {
			return nil, err
		}
		if row != nil {
			inviteLink = a.usrInviteURL(pyStr(row["token"]))
		}
	}
	lang := a.lang(r)
	provisionMsg := ""
	if revealed != "" {
		provisionMsg = a.usrProvisionMessage(pyStr(u["username"]), revealed, strings.TrimRight(a.Settings.BaseURL, "/")+"/portal", lang)
	}
	sshMissing := a.Settings.SSHEnabled && (truthy(u["ssh_access"]) || truthy(u["plan_ssh_access"])) && !truthy(u["ssh_pubkey"])
	var ideRow map[string]any
	ideState, ideLink, ideError := "", "", ""
	if a.Settings.IDEEnabled {
		if ideRow, err = a.usrGetIDE(c, uid); err != nil {
			return nil, err
		}
	}
	if ideRow != nil {
		sys, err := usrSystemUsername(pyStr(u["username"]))
		if err != nil {
			return nil, err
		}
		ideState = a.usrHost().ServiceState(c, sys)
		if ideLink, err = a.ideURL(pyStr(u["username"]), ideRow["port"], uid); err != nil {
			return nil, err
		}
	}
	if a.Settings.IDEEnabled {
		if ideError, err = a.usrIDEEligibility(c, uid); err != nil {
			return nil, err
		}
	}
	logList := make([]any, 0, len(logRows))
	for _, row := range logRows {
		m := usrCopy(row)
		m["detail"] = a.usrTranslateAuditDetail(row["detail"], lang)
		logList = append(logList, m)
	}
	owLink, err := a.userAccountLink(c, u["id"])
	if err != nil {
		return nil, err
	}
	return a.render(r, "admin_user", s, map[string]any{"ow_link": owLink, "u": u, "k": k, "plans": asList(plans), "log": logList,
		"ws":   a.adminWorkspaceInfo(c, usrInt(u["id"]), r),
		"jobs": asList(jobs), "live": live, "live_err": liveErr, "activated_at": act["m"], "now": a.nowUnix(),
		"ssh_enabled": a.Settings.SSHEnabled, "invite_link": inviteLink,
		"revealed_key": revealed, "provision_msg": provisionMsg, "ssh_key_missing": sshMissing,
		"ide_enabled": a.Settings.IDEEnabled, "ide_sso": a.ideSSOOn(), "ide_row": ideRow, "ide_state": ideState, "ide_link": ideLink,
		"ide_error": ideError, "personal_profile": a.profileMeta(c, uid)})
}

func (a *App) usrAdminUserAction(w http.ResponseWriter, r *http.Request, p map[string]string) (*response, error) {
	uid, bad, err := usrParamInt(p["uid"], "path", "uid")
	if bad != nil || err != nil {
		return bad, err
	}
	s, resp := a.needAdmin(r)
	if resp != nil {
		return resp, nil
	}
	form, err := a.usrFormOf(r, s)
	if err != nil {
		return nil, err
	}
	c := r.Context()
	back := fmt.Sprintf("/admin/users/%d", uid)
	st, err := a.Store.Row(c, "SELECT status FROM users WHERE id=?", uid)
	if err != nil {
		return nil, err
	}
	if st == nil || pyStr(st["status"]) == "deleted" {
		return a.redirect("/admin", s, "", a.tr(r, "用户不存在")), nil
	}
	actor := actorOf(s)
	pay := UsrRenewals(a)
	msg := ""
	// worker mode only: a refused/unknown account lock after suspend is
	// shown with the flash (it is also audited and retried by the reassert
	// pass); empty otherwise, so the flash is unchanged.
	lockNote := &wireLockNote{}
	fail := func(err error) (*response, error) {
		if usrActionErr(err) {
			return a.redirect(back, s, "", a.trf(r, "操作失败：{e}", "e", a.emsgAny(r, err))), nil
		}
		return nil, err
	}
	switch action := p["action"]; action {
	case "suspend":
		if err := a.usrSuspend(context.WithValue(c, wireLockNoteKey{}, lockNote), uid, usrPyStrip(form.Str("reason")), actor); err != nil {
			return fail(err)
		}
		msg = "已暂停：key 已删除，新请求返回 401。"
		done, err := pay.PauseRenewals(c, uid, actor)
		if err != nil {
			if isPaymentError(err) {
				e := a.tr(r, "已暂停，但支付渠道未确认停止自动续费，请到 Stripe 后台核对该用户的订阅。")
				if lockNote.text != "" {
					e += " " + lockNote.flash(a.lang(r))
				}
				return a.redirect(back, s, "", e), nil
			}
			return nil, err
		}
		if len(done) > 0 {
			msg = "已暂停：key 已删除，新请求返回 401；已购套餐的自动续费已停止，已付有效期保留。"
		}
	case "restore":
		if err := a.usrRestore(c, uid, actor); err != nil {
			return fail(err)
		}
		msg = "已恢复：原 key 可以继续使用。"
		done, err := pay.ResumeRenewals(c, uid, actor)
		if err != nil {
			if isPaymentError(err) {
				return a.redirect(back, s, "", a.tr(r, "已恢复，但支付渠道未确认重新开启自动续费，请到用户账单页核对。")), nil
			}
			return nil, err
		}
		if len(done) > 0 {
			msg = "已恢复：原 key 可以继续使用；暂停时停止的自动续费已重新开启。"
		}
	case "renew":
		if err := a.usrRenew(c, uid, form.Val("days"), actor); err != nil {
			return fail(err)
		}
		msg = "已续期。"
	case "rotate":
		if _, err := a.usrRotate(c, uid, actor); err != nil {
			return fail(err)
		}
		msg = "已轮换 key：旧 key 立即失效，用户下次登录面板时会看到新 key（只显示一次）。"
	case "pubkey":
		if err := a.usrSetPubkey(c, uid, form.Str("pubkey"), actor); err != nil {
			return fail(err)
		}
		msg = "SSH 公钥已更新。"
	case "edit":
		synced, err := a.usrEditUser(c, uid, form, actor)
		if err != nil {
			return fail(err)
		}
		msg = "用户资料已保存；到期时间、状态和现有 Key 保持不变。"
		if synced {
			msg += " 套餐模型与限额已同步。"
		}
	case "plan":
		synced, err := a.usrChangePlan(c, uid, form.Str("plan_id"), actor)
		if err != nil {
			return fail(err)
		}
		msg = "套餐已更换；到期时间、状态和现有 Key 保持不变。"
		if synced {
			msg += " 套餐模型与限额已同步。"
		} else {
			msg += " 本次未下发网关，账户状态与可用期限保持原状。"
		}
	case "limits":
		lim := map[string]any{}
		for _, f := range usrLimitFields {
			lim[f] = form.Val("limit_" + f)
		}
		lim["concurrency"] = form.Val("limit_concurrency")
		if err := a.usrSetUserLimits(c, uid, lim, actor); err != nil {
			return fail(err)
		}
		msg = "单独限制已保存并下发到网关。"
	case "reinvite":
		if _, err := a.usrReinvite(c, uid, "admin"); err != nil {
			return fail(err)
		}
		msg = a.tr(r, "邀请链接已重新生成，在页面顶部卡片里复制发送（旧链接已作废）。")
	case "ide_provision", "ide_reset", "ide_stop", "ide_start":
		row, err := a.Store.Row(c, "SELECT username FROM users WHERE id=?", uid)
		if err != nil {
			return nil, err
		}
		if row == nil {
			return a.redirect(back, s, "", a.tr(r, "用户不存在")), nil
		}
		un := pyStr(row["username"])
		if action != "ide_stop" {
			e, err := a.usrIDEEligibility(c, uid)
			if err != nil {
				return nil, err
			}
			if e != "" {
				return fail(kindErr("IdeError", e))
			}
		}
		host := a.usrHost()
		switch action {
		case "ide_provision":
			info, err := host.ProvisionIDE(c, uid, un, actor)
			if err != nil {
				return fail(err)
			}
			if a.ideSSOOn() {
				msg = a.tr(r, "网页 IDE 已开通。用户登录账号后即可打开。")
			} else if truthy(info["existing"]) {
				msg = "网页 IDE 已存在。未运行时点击启动；密码由用户在面板自行设置。"
			} else {
				msg = a.tr(r, "网页 IDE 已开通。请用户登录面板，自行设置 IDE 密码后使用。")
			}
		case "ide_reset":
			if a.ideSSOOn() {
				msg = a.tr(r, ideSSOLine)
				break
			}
			if reset := a.adminIDEReset(); reset != nil {
				// RC4: Root's authenticated reset job; the authorizer
				// re-validates this request's admin session and CSRF on
				// every invocation.
				if err := reset(c, uid, un, actor, a.adminResetAuthorizer(r, form.Str("csrf"), uid, un)); err != nil {
					return fail(err)
				}
			} else if _, err := host.AdminResetIDE(c, uid, un, actor); err != nil {
				return fail(err)
			}
			msg = a.tr(r, "旧 IDE 密码已失效。请用户登录面板，自行设置新 IDE 密码。")
		case "ide_stop":
			if svc := a.adminIDEService(); svc != nil {
				// RC7: Root's protected service job, bound like ide_reset.
				if err := svc(c, uid, un, actor, "stop", a.adminServiceAuthorizer(r, form.Str("csrf"), uid, un, "stop")); err != nil {
					return fail(err)
				}
			} else if err := host.StopIDE(c, un); err != nil {
				return fail(err)
			}
			msg = "IDE 已停止。"
		default:
			svc := a.adminIDEService()
			// RC7: with Root's service job the job writes the Claude
			// configuration itself (root context); only the in-process
			// path runs configure_gateway first, as Python.
			if svc == nil {
				if err := host.ConfigureGateway(c, uid, un); err != nil {
					return fail(err)
				}
			}
			if svc != nil {
				if err := svc(c, uid, un, actor, "start", a.adminServiceAuthorizer(r, form.Str("csrf"), uid, un, "start")); err != nil {
					return fail(err)
				}
			} else if err := host.StartIDE(c, un); err != nil {
				return fail(err)
			}
			msg = "IDE 已启动。"
			a.ensureStartupExtension(uid, un, false)
		}
	case "ws_quota":
		if err := a.adminSetWorkspaceQuota(c, uid, form.Str("quota_gb"), actor); err != nil {
			if errors.Is(err, errQuotaForm) || errors.Is(err, ErrQuotaValue) {
				return a.redirect(back, s, "", a.nodeText(r, "请填写 GB 数，留空则使用节点默认值。", "Enter a number of GB, or leave it blank for the node default.")), nil
			}
			return nil, err
		}
		return a.redirect(back, s, a.nodeText(r, "存储配额已保存。", "Storage quota saved."), ""), nil
	case "delete":
		billed, err := pay.HasOrders(c, uid)
		if err != nil {
			return nil, err
		}
		if _, err := a.usrDeleteUser(c, uid, actor); err != nil {
			return fail(err)
		}
		done := "用户已删除。"
		if billed {
			done = "用户已删除；已购套餐的自动续费已停止，账单记录已保留。"
		}
		return a.redirect("/admin", s, a.tr(r, done), ""), nil
	default:
		return a.redirect(back, s, "", a.tr(r, "未知操作")), nil
	}
	flash := a.tr(r, msg)
	if lockNote.text != "" {
		flash += " " + lockNote.flash(a.lang(r))
	}
	return a.redirect(back, s, flash, ""), nil
}

// ---------- admin: plans ----------

func (a *App) usrAdminPlans(w http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
	edit := int64(0)
	if raw, ok := usrQuery(r, "edit"); ok {
		n, bad, err := usrParamInt(raw, "query", "edit")
		if bad != nil || err != nil {
			return bad, err
		}
		edit = n
	}
	s, resp := a.needAdmin(r)
	if resp != nil {
		return resp, nil
	}
	plans, err := a.Store.Rows(r.Context(), "SELECT p.*, (SELECT COUNT(*) FROM users WHERE plan_id=p.id) AS n FROM plans p ORDER BY id")
	if err != nil {
		return nil, err
	}
	cur := map[string]any(nil)
	for _, p := range plans {
		if usrInt(p["id"]) == edit {
			cur = p
			break
		}
	}
	return a.render(r, "admin_plans", s, map[string]any{"plans": asList(plans), "cur": cur, "main_site_plans": a.NodePlansManaged(r.Context()), "main_site_plans_url": a.nodeMainSitePlans(r)})
}

func (a *App) usrAdminPlanSave(w http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
	s, resp := a.needAdmin(r)
	if resp != nil {
		return resp, nil
	}
	form, err := a.usrFormOf(r, s)
	if err != nil {
		return nil, err
	}
	id := int64(0)
	if raw := form.Str("id"); raw != "" {
		n, ok := pyInt(usrPyStrip(raw))
		if !ok {
			return nil, fmt.Errorf("invalid literal for int() with base 10: %s", pyRepr(raw))
		}
		id = n
	}
	_, errs, err := a.usrSavePlan(r.Context(), form, actorOf(s), id)
	if err != nil {
		if usrIsUserErr(err) {
			return a.redirect("/admin/plans", s, "", a.emsgAny(r, err)), nil
		}
		return nil, err
	}
	a.publicOffersChanged(r.Context())
	if len(errs) > 0 {
		if len(errs) > 3 {
			errs = errs[:3]
		}
		return a.redirect("/admin/plans", s, "", a.tr(r, "套餐已保存，但部分用户的限额没有同步到网关：")+strings.Join(errs, "；")), nil
	}
	return a.redirect("/admin/plans", s, a.tr(r, "套餐已保存，使用该套餐的用户已同步新限额。"), ""), nil
}

func (a *App) usrAdminPlanDelete(w http.ResponseWriter, r *http.Request, p map[string]string) (*response, error) {
	pid, bad, err := usrParamInt(p["pid"], "path", "pid")
	if bad != nil || err != nil {
		return bad, err
	}
	s, resp := a.needAdmin(r)
	if resp != nil {
		return resp, nil
	}
	if _, err := a.usrFormOf(r, s); err != nil {
		return nil, err
	}
	if err := a.usrDeletePlan(r.Context(), pid, actorOf(s)); err != nil {
		if usrIsUserErr(err) {
			return a.redirect("/admin/plans", s, "", a.emsgAny(r, err)), nil
		}
		return nil, err
	}
	a.publicOffersChanged(r.Context())
	return a.redirect("/admin/plans", s, a.tr(r, "套餐已删除。"), ""), nil
}

// ---------- admin: usage ----------

func (a *App) usrAdminUsage(w http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
	s, resp := a.needAdmin(r)
	if resp != nil {
		return resp, nil
	}
	c := r.Context()
	rows, err := a.Store.Rows(c, "SELECT id, username, status FROM users WHERE status NOT IN ('invited','deleted') ORDER BY username")
	if err != nil {
		return nil, err
	}
	latest, err := usrLatestUsage(c, a.Store.DB)
	if err != nil {
		return nil, err
	}
	return a.render(r, "admin_usage", s, map[string]any{"rows": asList(rows), "latest": latest})
}

func (a *App) usrAdminUsageRefresh(w http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
	s, resp := a.needAdmin(r)
	if resp != nil {
		return resp, nil
	}
	if _, err := a.usrFormOf(r, s); err != nil {
		return nil, err
	}
	var errs []string
	if err := a.usrSnapshotUsage(r.Context(), func(m string) {
		if strings.Contains(m, "failed") {
			errs = append(errs, m)
		}
	}, true); err != nil {
		return nil, err
	}
	if len(errs) > 0 {
		if len(errs) > 3 {
			errs = errs[:3]
		}
		return a.redirect("/admin/usage", s, "", a.tr(r, "部分用户读取失败：")+strings.Join(errs, "；")), nil
	}
	return a.redirect("/admin/usage", s, a.tr(r, "已从网关读取最新用量。"), ""), nil
}

// usrCSVField mirrors csv.writer's QUOTE_MINIMAL for the excel dialect.
func usrCSVField(s string) string {
	if strings.ContainsAny(s, ",\"\r\n") {
		return `"` + strings.ReplaceAll(s, `"`, `""`) + `"`
	}
	return s
}

func usrCSVRow(b *strings.Builder, fields ...string) {
	for i, f := range fields {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(usrCSVField(f))
	}
	b.WriteString("\r\n")
}

func (a *App) usrAdminExport(w http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
	_, resp := a.needAdmin(r)
	if resp != nil {
		return resp, nil
	}
	loc := a.Pages.loc
	day := func(v string, add int64) (int64, bool) {
		t, err := time.ParseInLocation("2006-1-2", v, loc)
		if err != nil || len(v) < 8 {
			return 0, false
		}
		return t.Unix() + add, true
	}
	user, _ := usrQuery(r, "user")
	start, _ := usrQuery(r, "start")
	end, _ := usrQuery(r, "end")
	query := "SELECT u.username, s.window, s.tokens_used, s.cost_used, s.recorded_at FROM usage_snapshots s " +
		"JOIN users u ON u.id=s.user_id WHERE 1=1"
	var args []any
	if user != "" {
		query += " AND u.username=?"
		args = append(args, user)
	}
	if t, ok := day(start, 0); start != "" && ok {
		query += " AND s.recorded_at>=?"
		args = append(args, t)
	}
	if t, ok := day(end, 86400); end != "" && ok {
		query += " AND s.recorded_at<?"
		args = append(args, t)
	}
	var b strings.Builder
	b.WriteString("\ufeff")
	usrCSVRow(&b, a.tr(r, "用户"), a.tr(r, "窗口"), a.tr(r, "已用 Token"), a.tr(r, "已用费用")+" (USD)", a.tr(r, "记录时间"))
	rows, err := a.Store.Rows(r.Context(), query+" ORDER BY s.recorded_at, u.username", args...)
	if err != nil {
		return nil, err
	}
	for _, row := range rows {
		cost, _ := toFloatIf(row["cost_used"])
		usrCSVRow(&b, pyStr(row["username"]), pyStr(row["window"]), pyStr(row["tokens_used"]),
			strconv.FormatFloat(cost, 'f', 4, 64), a.Pages.fmtTS(row["recorded_at"], true))
	}
	out := newResponse(200)
	out.header.Set("Content-Type", "text/csv; charset=utf-8")
	out.header.Set("Content-Disposition", `attachment; filename="usage-`+a.Now().In(loc).Format("20060102")+`.csv"`)
	out.body = []byte(b.String())
	return out, nil
}

// ---------- admin: registrations (self_service.pending / approve) ----------

const usrRegistrationSchema = `CREATE TABLE IF NOT EXISTS registration_requests (
       id INTEGER PRIMARY KEY, username TEXT NOT NULL, email TEXT NOT NULL,
       lang TEXT NOT NULL, timezone TEXT NOT NULL, token_hash TEXT UNIQUE NOT NULL,
       created_at INTEGER NOT NULL, verified_at INTEGER, status TEXT NOT NULL DEFAULT 'unverified',
       user_id INTEGER);
       CREATE TABLE IF NOT EXISTS recovery_throttle (email_hash TEXT PRIMARY KEY, sent_at INTEGER NOT NULL);`

func usrRegistrationTables(ctx context.Context, c usrQ) error {
	for _, stmt := range strings.Split(usrRegistrationSchema, ";") {
		if strings.TrimSpace(stmt) == "" {
			continue
		}
		if _, err := c.ExecContext(ctx, stmt); err != nil {
			return err
		}
	}
	return nil
}

// usrPendingRegistrations mirrors self_service.pending.
func (a *App) usrPendingRegistrations(ctx context.Context) ([]map[string]any, error) {
	if err := usrRegistrationTables(ctx, a.Store.DB); err != nil {
		return nil, err
	}
	return usrRows(ctx, a.Store.DB, "SELECT id,username,email,lang,timezone,created_at FROM registration_requests WHERE status='pending' ORDER BY created_at LIMIT 200")
}

// usrApproveRegistration mirrors self_service.approve: whether the
// activation mail was sent.
func (a *App) usrApproveRegistration(ctx context.Context, requestID int64, planID, actor, group string, ssh bool) (bool, error) {
	var row map[string]any
	err := a.usrTx(ctx, func(c *sql.Conn) error {
		if err := usrRegistrationTables(ctx, c); err != nil {
			return err
		}
		var err error
		row, err = usrRow(ctx, c, "SELECT * FROM registration_requests WHERE id=? AND status='pending'", requestID)
		if err != nil {
			return err
		}
		if row == nil {
			return userErr("申请不存在或已处理")
		}
		taken, err := usrRow(ctx, c, "SELECT 1 FROM users WHERE username=? OR lower(trim(email))=?", row["username"], row["email"])
		if err != nil {
			return err
		}
		if taken != nil {
			return userErr("已有同名或同邮箱账户，请在用户管理中核对")
		}
		_, err = c.ExecContext(ctx, "UPDATE registration_requests SET status='processing' WHERE id=?", requestID)
		return err
	})
	if err != nil {
		return false, err
	}
	url, err := a.usrCreateUser(ctx, pyStr(row["username"]), pyStr(row["email"]), planID, "", actor, group, ssh)
	if err != nil {
		if _, e := a.Store.DB.ExecContext(ctx, "UPDATE registration_requests SET status='pending' WHERE id=? AND status='processing'", requestID); e != nil {
			return false, e
		}
		return false, err
	}
	err = a.usrTx(ctx, func(c *sql.Conn) error {
		u, err := usrRow(ctx, c, "SELECT id FROM users WHERE username=?", row["username"])
		if err != nil {
			return err
		}
		if _, err := c.ExecContext(ctx, "UPDATE users SET lang=? WHERE id=?", siteLangPage(pyStr(row["lang"])), u["id"]); err != nil {
			return err
		}
		_, err = c.ExecContext(ctx, "UPDATE registration_requests SET status='approved',user_id=? WHERE id=?", u["id"], requestID)
		return err
	})
	if err != nil {
		return false, err
	}
	// the exact site language for the account (1.0.17)
	if l := pyStr(row["lang"]); l != "zh" && l != "en" && SiteLanguage(l) {
		if u, err := usrRow(ctx, a.Store.DB, "SELECT id FROM users WHERE username=?", row["username"]); err == nil && u != nil {
			if uid, ok := toInt64(u["id"]); ok {
				_ = a.Store.KVSet(ctx, kvUILang(uid), l, a.nowUnix())
			}
		}
	}
	subject := "激活你的账户"
	if l := pyStr(row["lang"]); l != "zh" {
		subject = mailf(l, "Activate your account")
	}
	ok, _ := a.usrMail(ctx, pyStr(row["email"]), subject, url)
	return ok, nil
}

func (a *App) usrAdminRegistrations(w http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
	s, resp := a.needAdmin(r)
	if resp != nil {
		return resp, nil
	}
	c := r.Context()
	plans, err := a.Store.Rows(c, "SELECT id,name FROM plans ORDER BY id")
	if err != nil {
		return nil, err
	}
	reqs, err := a.usrPendingRegistrations(c)
	if err != nil {
		return nil, err
	}
	return a.render(r, "admin_registrations", s, map[string]any{"requests": asList(reqs), "plans": asList(plans)})
}

func (a *App) usrAdminRegistrationApprove(w http.ResponseWriter, r *http.Request, p map[string]string) (*response, error) {
	id, bad, err := usrParamInt(p["request_id"], "path", "request_id")
	if bad != nil || err != nil {
		return bad, err
	}
	s, resp := a.needAdmin(r)
	if resp != nil {
		return resp, nil
	}
	form, err := a.usrFormOf(r, s)
	if err != nil {
		return nil, err
	}
	sent, err := a.usrApproveRegistration(r.Context(), id, form.Str("plan_id"), actorOf(s), form.Str("ugroup"), form.Str("ssh_access") == "1")
	if err != nil {
		if usrIsUserErr(err) {
			return a.redirect("/admin/registrations", s, "", a.emsgAny(r, err)), nil
		}
		return nil, err
	}
	if sent {
		return a.redirect("/admin/registrations", s, a.tr(r, "已创建待激活用户并发送邮件。"), ""), nil
	}
	return a.redirect("/admin/registrations", s, a.tr(r, "已创建待激活用户，但邮件发送失败；请在用户详情复制邀请链接或重新发信。"), ""), nil
}
