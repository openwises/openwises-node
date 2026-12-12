package instanceweb

import (
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"
)

// Port of platform/app/users.py (the src-tree version): password hashing
// hooks, public-key checks, limits, plans, invites / reset links,
// activation and the admin's changes. submit_own_pubkey and
// reveal_current_own_key (portal) are not part of this area.

const usrDay = 86400

var (
	usrUsernameRE = regexp.MustCompile(`^[a-z0-9_]{3,20}$`)
	usrPubkeyRE   = regexp.MustCompile(`^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(256|384|521)|sk-ssh-ed25519@openssh\.com|` +
		`sk-ecdsa-sha2-nistp256@openssh\.com) [A-Za-z0-9+/=]{40,}( [^\r\n]{0,200})?$`)
	usrPySpaceClass = `\s\x{1c}-\x{1f}\x{85}\x{a0}\p{Z}`
	usrEmailRE      = regexp.MustCompile(`^[^@` + usrPySpaceClass + `]+@[^@` + usrPySpaceClass + `]+\.[^@` + usrPySpaceClass + `]+$`)
)

// usrForm is a parsed request form; Get mirrors Starlette FormData.get
// (the last value of a repeated field).
type usrForm map[string][]string

func (f usrForm) Get(k string) (string, bool) {
	v, ok := f[k]
	if !ok || len(v) == 0 {
		return "", false
	}
	return v[len(v)-1], true
}

func (f usrForm) Str(k string) string { v, _ := f.Get(k); return v }

func (f usrForm) Val(k string) any {
	if v, ok := f.Get(k); ok {
		return v
	}
	return nil
}

func usrIsUserErr(err error) bool {
	var ie *I18nError
	return errors.As(err, &ie) && ie.Kind == "UserError"
}

// usrGetUser mirrors users.get_user.
func (a *App) usrGetUser(ctx context.Context, c usrQ, uid any) (map[string]any, error) {
	u, err := usrRow(ctx, c, "SELECT * FROM users WHERE id=?", uid)
	if err != nil {
		return nil, err
	}
	if u == nil {
		return nil, userErr("用户不存在")
	}
	return u, nil
}

// usrGetPlan mirrors users.get_plan.
func usrGetPlan(ctx context.Context, c usrQ, planID any) (map[string]any, error) {
	if !truthy(planID) {
		return map[string]any(nil), nil
	}
	return usrRow(ctx, c, "SELECT * FROM plans WHERE id=?", planID)
}

func (a *App) usrInviteURL(token string) string { return a.Settings.BaseURL + "/invite/" + token }

// usrCleanPubkey mirrors users.clean_pubkey.
func usrCleanPubkey(text string) (string, error) {
	k := strings.Join(usrPySplit(text), " ")
	if k == "" {
		return "", nil
	}
	if strings.Contains(k, "PRIVATE KEY") || strings.Contains(k, "BEGIN OPENSSH") || strings.Contains(k, "BEGIN RSA PRIVATE") {
		return "", userErr("这是私钥！绝不能提交私钥，只提交 .pub 公钥文件的内容")
	}
	if !usrPubkeyRE.MatchString(k) {
		return "", userErr("公钥格式不正确，应该以 ssh-ed25519 开头，你是不是贴成了私钥？")
	}
	parts := strings.Fields(k)
	keytype := parts[0]
	raw, err := base64.StdEncoding.DecodeString(parts[1])
	if err != nil {
		return "", userErr("公钥内容损坏，请重新复制")
	}
	minLen, ok := map[string]int{"ssh-ed25519": 51, "ssh-rsa": 100, "ecdsa-sha2-nistp256": 60,
		"ecdsa-sha2-nistp384": 80, "ecdsa-sha2-nistp521": 100}[keytype]
	if !ok {
		minLen = 40
	}
	if strings.HasPrefix(keytype, "sk-") {
		minLen = 51
	}
	if len(raw) < minLen || keytype == "ssh-ed25519" && len(raw) != 51 {
		return "", userErr("公钥内容损坏，请重新复制")
	}
	return k, nil
}

// usrApplyPlan mirrors users.apply_plan.
func (a *App) usrApplyPlan(ctx context.Context, uid any) error {
	if w := wireWritersOf(a); w != nil {
		id, _ := toInt64(uid)
		return wireErr(w.ApplyPlan(ctx, id))
	}
	db := a.Store.DB
	u, err := a.usrGetUser(ctx, db, uid)
	if err != nil {
		return err
	}
	k, err := usrRow(ctx, db, "SELECT key_id FROM gateway_keys WHERE user_id=?", uid)
	if err != nil {
		return err
	}
	plan, err := usrGetPlan(ctx, db, u["plan_id"])
	if err != nil {
		return err
	}
	if k == nil || !truthy(k["key_id"]) || plan == nil {
		return nil
	}
	keyID := pyStr(k["key_id"])
	if err := a.usrSetLimits(ctx, keyID, usrEffectiveLimits(u, plan)); err != nil {
		return err
	}
	return a.usrSetModels(ctx, keyID, usrPlanModels(plan))
}

// usrPauseUncertain mirrors users._pause_uncertain_quota.
func (a *App) usrPauseUncertain(ctx context.Context, uid int64, actor string) error {
	return a.usrTx(ctx, func(c *sql.Conn) error {
		if _, err := c.ExecContext(ctx, "UPDATE users SET status='suspended',reason='quota_sync_failed' "+
			"WHERE id=? AND status='active'", uid); err != nil {
			return err
		}
		return a.audit(ctx, c, actor, "user.limits.uncertain", fmt.Sprint(uid), "quota sync requires review")
	})
}

func usrCopy(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

// usrSetUserLimits mirrors users.set_user_limits.
func (a *App) usrSetUserLimits(ctx context.Context, uid int64, limits map[string]any, actor string) error {
	if w := wireWritersOf(a); w != nil {
		return wireErr(w.SetUserLimits(ctx, uid, limits, actor))
	}
	fields := append(append([]string(nil), usrLimitFields...), "concurrency")
	clean := map[string]any{}
	for _, f := range fields {
		v, err := usrNum(limits[f], strings.HasSuffix(f, "_cost"))
		if err != nil {
			return err
		}
		clean[f] = v
	}
	attempted := false
	var key, oldUser, plan map[string]any
	err := a.usrTx(ctx, func(c *sql.Conn) error {
		var err error
		if oldUser, err = a.usrGetUser(ctx, c, uid); err != nil {
			return err
		}
		if plan, err = usrGetPlan(ctx, c, oldUser["plan_id"]); err != nil {
			return err
		}
		candidate := usrCopy(oldUser)
		for k, v := range clean {
			candidate[k] = v
		}
		newLimits := usrEffectiveLimits(candidate, plan)
		for _, l := range newLimits {
			if _, err := l.Args(); err != nil {
				return err
			}
		}
		if key, err = usrRow(ctx, c, "SELECT key_id FROM gateway_keys WHERE user_id=?", uid); err != nil {
			return err
		}
		if key != nil && truthy(key["key_id"]) && plan != nil {
			attempted = true
			if err := a.usrSetLimits(ctx, pyStr(key["key_id"]), newLimits); err != nil {
				return err
			}
		}
		args := []any{}
		for _, f := range fields {
			args = append(args, clean[f])
		}
		args = append(args, uid)
		if _, err := c.ExecContext(ctx, "UPDATE users SET win5h_tokens=?,win5h_cost=?,day_tokens=?,day_cost=?,"+
			"week_tokens=?,week_cost=?,month_tokens=?,month_cost=?,concurrency=? WHERE id=?", args...); err != nil {
			return err
		}
		parts := make([]string, 0, len(fields))
		for _, f := range fields {
			if truthy(clean[f]) {
				parts = append(parts, f+"="+pyStr(clean[f]))
			} else {
				parts = append(parts, f+"=套餐")
			}
		}
		return a.audit(ctx, c, actor, "user.limits.set", pyStr(oldUser["username"]), strings.Join(parts, ","))
	})
	if err == nil {
		return nil
	}
	if attempted {
		if e := a.usrSetLimits(ctx, pyStr(key["key_id"]), usrEffectiveLimits(oldUser, plan)); e != nil {
			if pe := a.usrPauseUncertain(ctx, uid, actor); pe != nil {
				return pe
			}
			return userErr("网关同步及恢复未完成，账号已暂停；请检查额度后恢复。")
		}
	}
	if usrIsUserErr(err) {
		return err
	}
	return userErr("额度保存失败，原设置已保留。")
}

// usrSavePlan mirrors users.save_plan: (plan id, gateway sync errors).
func (a *App) usrSavePlan(ctx context.Context, form usrForm, actor string, planID int64) (int64, []string, error) {
	if w := wireWritersOf(a); w != nil {
		id, errs, err := w.SavePlan(ctx, wireForm(form), actor, planID)
		return id, errs, wireErr(err)
	}
	name := usrPyStrip(form.Str("name"))
	if name == "" {
		return 0, nil, userErr("套餐名称不能为空")
	}
	days, err := usrNum(form.Val("duration_days"), false)
	if err != nil {
		return 0, nil, err
	}
	if !truthy(days) {
		return 0, nil, userErr("时长（天）必须大于 0")
	}
	models := strings.Join(usrPySplit(strings.ReplaceAll(form.Str("models"), ",", " ")), " ")
	vals := []any{name, days}
	for _, f := range []string{"win5h", "day", "week", "month"} {
		t, err := usrNum(form.Val(f+"_tokens"), false)
		if err != nil {
			return 0, nil, err
		}
		cost, err := usrNum(form.Val(f+"_cost"), true)
		if err != nil {
			return 0, nil, err
		}
		vals = append(vals, t, cost)
	}
	ssh := int64(0)
	if form.Str("ssh_access") != "" {
		ssh = 1
	}
	conc, err := usrNum(form.Val("concurrency"), false)
	if err != nil {
		return 0, nil, err
	}
	vals = append(vals, models, ssh, conc)
	var active []int64
	err = a.usrTx(ctx, func(c *sql.Conn) error {
		var err error
		if planID != 0 {
			_, err = c.ExecContext(ctx, "UPDATE plans SET name=?, duration_days=?, win5h_tokens=?, win5h_cost=?, day_tokens=?, day_cost=?, week_tokens=?, week_cost=?, "+
				"month_tokens=?, month_cost=?, models=?, ssh_access=?, concurrency=? WHERE id=?", append(vals, planID)...)
			if err == nil {
				err = a.audit(ctx, c, actor, "plan.update", name, "")
			}
		} else {
			var res sql.Result
			res, err = c.ExecContext(ctx, "INSERT INTO plans (name, duration_days, win5h_tokens, win5h_cost, day_tokens, day_cost, week_tokens, week_cost, "+
				"month_tokens, month_cost, models, ssh_access, concurrency, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)", append(vals, a.nowUnix())...)
			if err == nil {
				planID, _ = res.LastInsertId()
				err = a.audit(ctx, c, actor, "plan.create", name, "")
			}
		}
		if err != nil {
			if strings.Contains(err.Error(), "UNIQUE") {
				return userErr("已经有同名套餐")
			}
			return err
		}
		rows, err := usrRows(ctx, c, "SELECT id FROM users WHERE plan_id=? AND status='active'", planID)
		for _, r := range rows {
			active = append(active, usrInt(r["id"]))
		}
		return err
	})
	if err != nil {
		return 0, nil, err
	}
	var errs []string
	for _, uid := range active {
		if err := a.usrApplyPlan(ctx, uid); err != nil {
			if !usrIsGatewayErr(err) {
				return 0, nil, err
			}
			errs = append(errs, err.Error())
		}
	}
	return planID, errs, nil
}

func usrTableExists(ctx context.Context, c usrQ, name string) (bool, error) {
	row, err := usrRow(ctx, c, "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", name)
	return row != nil, err
}

// usrDeletePlan mirrors users.delete_plan.
func (a *App) usrDeletePlan(ctx context.Context, planID int64, actor string) error {
	if w := wireWritersOf(a); w != nil {
		return wireErr(w.DeletePlan(ctx, planID, actor))
	}
	return a.usrTx(ctx, func(c *sql.Conn) error {
		n, err := usrRow(ctx, c, "SELECT COUNT(*) AS n FROM users WHERE plan_id=?", planID)
		if err != nil {
			return err
		}
		if cnt := usrInt(n["n"]); cnt != 0 {
			return userErr("还有 {n} 个用户在用这个套餐，先给他们换套餐", "n", fmt.Sprint(cnt))
		}
		for _, table := range []string{"payment_offers", "payment_orders"} {
			ok, err := usrTableExists(ctx, c, table)
			if err != nil {
				return err
			}
			if ok {
				row, err := usrRow(ctx, c, "SELECT 1 FROM "+table+" WHERE plan_id=? LIMIT 1", planID)
				if err != nil {
					return err
				}
				if row != nil {
					return userErr("此套餐已关联支付报价或订单，请下架报价并保留套餐记录。")
				}
			}
		}
		p, err := usrGetPlan(ctx, c, planID)
		if err != nil {
			return err
		}
		if _, err := c.ExecContext(ctx, "DELETE FROM plans WHERE id=?", planID); err != nil {
			return err
		}
		target := fmt.Sprint(planID)
		if p != nil {
			target = pyStr(p["name"])
		}
		return a.audit(ctx, c, actor, "plan.delete", target, "")
	})
}

// usrNewInvite mirrors users._new_invite.
func (a *App) usrNewInvite(ctx context.Context, c usrQ, uid int64, kind string, days int64) (string, error) {
	token := a.usrTokenHex(16)
	if _, err := c.ExecContext(ctx, "DELETE FROM invites WHERE user_id=? AND used_at IS NULL AND kind=?", uid, kind); err != nil {
		return "", err
	}
	_, err := c.ExecContext(ctx, "INSERT INTO invites (token, user_id, expires_at, kind) VALUES (?,?,?,?)",
		token, uid, a.nowUnix()+days*usrDay, kind)
	return token, err
}

// usrCreateUser mirrors users.create_user (returns the invite link).
// planID is the raw form value; a non-integer is Python's ValueError.
func (a *App) usrCreateUser(ctx context.Context, username, email, planID, pubkey, actor, ugroup string, ssh bool) (string, error) {
	username = strings.ToLower(usrPyStrip(username))
	email = usrPyStrip(email)
	switch ugroup {
	case "all", "claude", "openai", "gemini":
	default:
		ugroup = "all"
	}
	if !usrUsernameRE.MatchString(username) {
		return "", userErr("用户名只能用小写字母、数字和下划线，3–20 位")
	}
	if email != "" && !usrEmailRE.MatchString(email) {
		return "", userErr("邮箱格式不对")
	}
	if (ugroup == "all" || ugroup == "claude") && !ssh {
		return "", userErr("Claude 系列模型必须通过服务器调用（安全要求），SSH 权限为必选项")
	}
	pubkey, err := usrCleanPubkey(pubkey)
	if err != nil {
		return "", err
	}
	pid := int64(0)
	if planID != "" {
		n, ok := pyInt(usrPyStrip(planID))
		if !ok {
			return "", fmt.Errorf("invalid literal for int() with base 10: %s", pyRepr(planID))
		}
		pid = n
	}
	sshFlag := int64(0)
	if ssh {
		sshFlag = 1
	}
	var token string
	err = a.usrTx(ctx, func(c *sql.Conn) error {
		plan, err := usrGetPlan(ctx, c, pid)
		if err != nil {
			return err
		}
		if plan == nil {
			return userErr("请选择套餐")
		}
		if row, err := usrRow(ctx, c, "SELECT 1 FROM users WHERE username=?", username); err != nil {
			return err
		} else if row != nil {
			return userErr("用户名已存在")
		}
		uid, err := usrNextUserID(ctx, c)
		if err != nil {
			return err
		}
		if _, err := c.ExecContext(ctx, "INSERT INTO users (id, username, email, status, plan_id, ssh_pubkey, ugroup, ssh_access, created_at) "+
			"VALUES (?,?,?, 'invited', ?,?,?,?,?)", uid, username, email, plan["id"], pubkey, ugroup, sshFlag, a.nowUnix()); err != nil {
			return err
		}
		if token, err = a.usrNewInvite(ctx, c, uid, "invite", a.usrInviteDays()); err != nil {
			return err
		}
		return a.audit(ctx, c, actor, "user.create", username,
			fmt.Sprintf("plan=%s group=%s ssh=%d", pyStr(plan["name"]), ugroup, sshFlag))
	})
	if err != nil {
		return "", err
	}
	return a.usrInviteURL(token), nil
}

// usrReinvite mirrors users.reinvite.
func (a *App) usrReinvite(ctx context.Context, uid int64, actor string) (string, error) {
	var token string
	err := a.usrTx(ctx, func(c *sql.Conn) error {
		u, err := a.usrGetUser(ctx, c, uid)
		if err != nil {
			return err
		}
		if pyStr(u["status"]) != "invited" {
			return userErr("用户已经激活，不需要邀请链接")
		}
		if token, err = a.usrNewInvite(ctx, c, uid, "invite", a.usrInviteDays()); err != nil {
			return err
		}
		return a.audit(ctx, c, actor, "user.reinvite", pyStr(u["username"]), "")
	})
	if err != nil {
		return "", err
	}
	return a.usrInviteURL(token), nil
}

// usrInviteUser mirrors users.invite_user.
func (a *App) usrInviteUser(ctx context.Context, token string) (map[string]any, error) {
	return usrRow(ctx, a.Store.DB, "SELECT u.* FROM invites i JOIN users u ON u.id=i.user_id WHERE i.token=? AND i.used_at IS NULL "+
		"AND i.expires_at>? AND u.status='invited' AND i.kind='invite'", token, a.nowUnix())
}

func usrLangOr(lang string) string {
	if lang == "zh" || lang == "en" {
		return lang
	}
	return "zh"
}

// usrActivate mirrors users.activate.
func (a *App) usrActivate(ctx context.Context, token, pw, lang string) (int64, error) {
	if utf8.RuneCountInString(pw) < 8 {
		return 0, userErr("密码至少 8 位")
	}
	u, err := a.usrInviteUser(ctx, token)
	if err != nil {
		return 0, err
	}
	if u == nil {
		return 0, userErr("邀请链接无效、已使用或已过期，请联系管理员重新发送")
	}
	uid := usrInt(u["id"])
	username := pyStr(u["username"])
	plan, err := usrGetPlan(ctx, a.Store.DB, u["plan_id"])
	if err != nil {
		return 0, err
	}
	gw := a.usrGW()
	stale, err := gw.FindKey(ctx, username)
	if err != nil {
		return 0, err
	}
	if stale != nil {
		if err := gw.RemoveKey(ctx, stale.ID); err != nil {
			return 0, err
		}
	}
	keyID, secret, err := gw.AddKey(ctx, username, "")
	if err != nil {
		return 0, err
	}
	var job int64
	err = func() error {
		if err := a.usrSetLimits(ctx, keyID, usrEffectiveLimits(u, plan)); err != nil {
			return err
		}
		if err := a.usrSetModels(ctx, keyID, usrPlanModels(plan)); err != nil {
			return err
		}
		if plan == nil {
			return errors.New("TypeError: 'NoneType' object is not subscriptable")
		}
		hash, err := HashPassword(pw)
		if err != nil {
			return err
		}
		blob, err := a.Store.Encrypt(secret)
		if err != nil {
			return err
		}
		t := a.nowUnix()
		return a.usrTx(ctx, func(c *sql.Conn) error {
			n, err := usrExec(ctx, c, "UPDATE invites SET used_at=? WHERE token=? AND used_at IS NULL", t, token)
			if err != nil {
				return err
			}
			if n == 0 {
				return userErr("邀请链接已被使用")
			}
			if _, err := c.ExecContext(ctx, "UPDATE users SET password_hash=?, status='active', expires_at=?, reason='' WHERE id=?",
				hash, t+usrInt(plan["duration_days"])*usrDay, uid); err != nil {
				return err
			}
			if _, err := c.ExecContext(ctx, "INSERT INTO gateway_keys (user_id, key_name, key_id, secret_enc, shown, updated_at) "+
				"VALUES (?,?,?,?,0,?)", uid, username, keyID, blob, t); err != nil {
				return err
			}
			if err := a.audit(ctx, c, username, "user.activate", username, ""); err != nil {
				return err
			}
			user, err := a.usrGetUser(ctx, c, uid)
			if err != nil {
				return err
			}
			job, err = a.usrHookEnqueue(ctx, c, "user.activated", user, "")
			return err
		})
	}()
	if err != nil {
		if rerr := gw.RemoveKey(ctx, keyID); rerr != nil {
			return 0, rerr
		}
		return 0, err
	}
	host := a.usrHost()
	if effectiveSSH(u, plan) {
		if err := host.ProvisionUser(ctx, username, pyStr(u["ssh_pubkey"]), secret); err != nil {
			err = a.audit(ctx, nil, "system", "ssh.provision_failed", username, err.Error())
			if err != nil {
				return 0, err
			}
		} else if err := a.audit(ctx, nil, "system", "ssh.provisioned", username, "u_"+username); err != nil {
			return 0, err
		}
		if a.Settings.IDEEnabled {
			info, err := host.ProvisionIDE(ctx, uid, username, "")
			if err != nil {
				err = a.audit(ctx, nil, "system", "ide.provision_failed", username, err.Error())
			} else {
				err = a.audit(ctx, nil, "system", "ide.provisioned", username, pyStr(info["url"]))
				// Report the new IDE host now, not on the next orders pass.
				if werr := a.WriteIDEHosts(ctx); werr != nil {
					a.logf("instance: ide hosts: %v", werr)
				}
			}
			if err != nil {
				return 0, err
			}
		}
	}
	if job != 0 {
		if err := a.usrHookDeliver(ctx, job); err != nil {
			return 0, err
		}
	}
	if _, err := a.Store.DB.ExecContext(ctx, "UPDATE users SET lang=? WHERE id=?", usrLangOr(lang), uid); err != nil {
		return 0, err
	}
	if err := a.usrSendWelcome(ctx, uid, secret, lang); err != nil {
		return 0, err
	}
	return uid, nil
}

// usrSendWelcome mirrors users.send_welcome.
func (a *App) usrSendWelcome(ctx context.Context, uid int64, secret, lang string) error {
	db := a.Store.DB
	u, err := a.usrGetUser(ctx, db, uid)
	if err != nil {
		return err
	}
	plan, err := usrGetPlan(ctx, db, u["plan_id"])
	if err != nil {
		return err
	}
	if !truthy(u["email"]) || !a.mailConfigured(ctx) {
		return nil
	}
	ideLink, ideTemp := "", ""
	if a.Settings.IDEEnabled {
		row, err := a.usrGetIDE(ctx, uid)
		if err == nil {
			t, terr := a.usrHost().RevealTemp(ctx, uid)
			if terr == nil && row != nil && t != "" {
				// ide_url(username, port) without user_id: a {host_label}
				// template raises there, which send_welcome swallows.
				if link, lerr := a.ideURL(pyStr(u["username"]), row["port"], nil); lerr == nil {
					ideLink, ideTemp = link, t
				}
			}
		}
	}
	models := ""
	if plan != nil {
		models = pyStr(plan["models"])
	}
	if code := a.mailLang(ctx, u); code != "zh" && code != "en" {
		lang = code // the account's own site language (1.0.17)
	}
	text := a.usrMailText(pyStr(u["username"]), secret, models, effectiveSSH(u, plan), a.usrPortalURL(), ideLink, ideTemp, lang)
	subject := "你的 AI 接口账户已开通"
	if lang != "zh" && lang != "" {
		subject = mailf(lang, "Your AI API account is ready")
	}
	ok, errText := a.usrMail(ctx, pyStr(u["email"]), subject, text)
	action := "mail.failed"
	if ok {
		action = "mail.welcome"
	}
	return a.audit(ctx, nil, "system", action, pyStr(u["username"]), errText)
}

// usrEditUser mirrors users.edit_user: gateway_synced.
func (a *App) usrEditUser(ctx context.Context, uid int64, form usrForm, actor string) (bool, error) {
	if w := wireWritersOf(a); w != nil {
		r, err := w.EditUser(ctx, uid, wireForm(form), actor)
		return r.GatewaySynced, wireErr(err)
	}
	email := usrPyStrip(form.Str("email"))
	group := form.Str("ugroup")
	if utf8.RuneCountInString(email) > 254 || email != "" && !usrEmailOK(email) {
		return false, userErr("邮箱格式不正确")
	}
	switch group {
	case "all", "claude", "openai", "gemini":
	default:
		return false, userErr("模型分组无效")
	}
	planID := int64(0)
	if raw := form.Str("plan_id"); raw != "" {
		n, ok := pyInt(usrPyStrip(raw))
		if !ok {
			return false, userErr("套餐不存在")
		}
		planID = n
	}
	var oldUser, oldPlan, key map[string]any
	attempted, synced := false, false
	err := a.usrTx(ctx, func(c *sql.Conn) error {
		var err error
		if oldUser, err = a.usrGetUser(ctx, c, uid); err != nil {
			return err
		}
		if oldPlan, err = usrGetPlan(ctx, c, oldUser["plan_id"]); err != nil {
			return err
		}
		plan, err := usrGetPlan(ctx, c, planID)
		if err != nil {
			return err
		}
		if plan == nil {
			return userErr("套餐不存在")
		}
		if key, err = usrRow(ctx, c, "SELECT key_id FROM gateway_keys WHERE user_id=?", uid); err != nil {
			return err
		}
		if !pyEq(planID, oldUser["plan_id"]) && pyStr(oldUser["status"]) == "active" &&
			truthy(oldUser["expires_at"]) && usrInt(oldUser["expires_at"]) > a.nowUnix() && key != nil && truthy(key["key_id"]) {
			candidate := usrCopy(oldUser)
			candidate["plan_id"], candidate["email"], candidate["ugroup"] = planID, email, group
			attempted = true
			if err := a.usrSetModels(ctx, pyStr(key["key_id"]), usrPlanModels(plan)); err != nil {
				return err
			}
			if err := a.usrSetLimits(ctx, pyStr(key["key_id"]), usrEffectiveLimits(candidate, plan)); err != nil {
				return err
			}
			synced = true
		}
		if _, err := c.ExecContext(ctx, "UPDATE users SET email=?,ugroup=?,plan_id=? WHERE id=?", email, group, planID, uid); err != nil {
			return err
		}
		return a.audit(ctx, c, actor, "user.edit", pyStr(oldUser["username"]), "email/group/plan; status/expiry/key preserved")
	})
	if err == nil {
		return synced, nil
	}
	if attempted {
		keyID := pyStr(key["key_id"])
		e := a.usrSetModels(ctx, keyID, usrPlanModels(oldPlan))
		if e == nil {
			e = a.usrSetLimits(ctx, keyID, usrEffectiveLimits(oldUser, oldPlan))
		}
		if e != nil {
			if pe := a.usrPauseUncertain(ctx, uid, actor); pe != nil {
				return false, pe
			}
			return false, userErr("网关同步及恢复未完成，账号已暂停；请检查额度后恢复。")
		}
	}
	if usrIsUserErr(err) {
		return false, err
	}
	return false, userErr("保存失败，用户资料未更改；网关原设置已恢复。")
}

func usrEmailOK(email string) bool {
	if strings.Count(email, "@") != 1 {
		return false
	}
	local, domain, _ := strings.Cut(email, "@")
	if local == "" || domain == "" {
		return false
	}
	for _, c := range email {
		if usrPySpace(c) || c < 32 || c == '<' || c == '>' {
			return false
		}
	}
	return true
}

// usrChangePlan mirrors users.change_plan.
func (a *App) usrChangePlan(ctx context.Context, uid int64, planID string, actor string) (bool, error) {
	u, err := a.usrGetUser(ctx, a.Store.DB, uid)
	if err != nil {
		return false, err
	}
	return a.usrEditUser(ctx, uid, usrForm{"email": {pyStr(u["email"])}, "ugroup": {pyStr(u["ugroup"])},
		"plan_id": {planID}}, actor)
}

// usrRenew mirrors users.renew.
func (a *App) usrRenew(ctx context.Context, uid int64, days any, actor string) error {
	n, err := usrNum(days, false)
	if err != nil {
		return err
	}
	if !truthy(n) {
		return userErr("续期天数必须大于 0")
	}
	d := usrInt(n)
	var status string
	err = a.usrTx(ctx, func(c *sql.Conn) error {
		u, err := a.usrGetUser(ctx, c, uid)
		if err != nil {
			return err
		}
		status = pyStr(u["status"])
		if status == "invited" {
			return userErr("用户还没激活")
		}
		base := a.nowUnix()
		if e := usrInt(u["expires_at"]); e > base {
			base = e
		}
		if _, err := c.ExecContext(ctx, "UPDATE users SET expires_at=?, notified_expiring_at=NULL WHERE id=?", base+d*usrDay, uid); err != nil {
			return err
		}
		return a.audit(ctx, c, actor, "user.renew", pyStr(u["username"]), fmt.Sprintf("+%d days", d))
	})
	if err != nil {
		return err
	}
	if status == "expired" {
		return a.usrRestore(ctx, uid, actor)
	}
	return nil
}

// usrRotate mirrors users.rotate (returns the new secret).
func (a *App) usrRotate(ctx context.Context, uid int64, actor string) (string, error) {
	db := a.Store.DB
	u, err := a.usrGetUser(ctx, db, uid)
	if err != nil {
		return "", err
	}
	k, err := usrRow(ctx, db, "SELECT * FROM gateway_keys WHERE user_id=?", uid)
	if err != nil {
		return "", err
	}
	if k == nil {
		return "", userErr("用户还没有 key")
	}
	gw := a.usrGW()
	secret, err := gw.NewSecret(ctx)
	if err != nil {
		return "", err
	}
	var keyID any
	if truthy(k["key_id"]) {
		if err := gw.RemoveKey(ctx, pyStr(k["key_id"])); err != nil {
			return "", err
		}
		id, _, err := gw.AddKey(ctx, pyStr(k["key_name"]), secret)
		if err != nil {
			return "", err
		}
		keyID = id
	}
	blob, err := a.Store.Encrypt(secret)
	if err != nil {
		return "", err
	}
	err = a.usrTx(ctx, func(c *sql.Conn) error {
		if _, err := c.ExecContext(ctx, "UPDATE gateway_keys SET key_id=?, secret_enc=?, shown=0, updated_at=? WHERE user_id=?",
			keyID, blob, a.nowUnix(), uid); err != nil {
			return err
		}
		return a.audit(ctx, c, actor, "key.rotate", pyStr(u["username"]), "")
	})
	if err != nil || !truthy(keyID) {
		return secret, err
	}
	if err := a.usrApplyPlan(ctx, uid); err != nil {
		return "", err
	}
	plan, err := usrGetPlan(ctx, db, u["plan_id"])
	if err != nil {
		return "", err
	}
	if pyStr(u["status"]) == "active" && effectiveSSH(u, plan) {
		username := pyStr(u["username"])
		host := a.usrHost()
		syncErr := host.WriteGatewayEnv(ctx, username, secret)
		if syncErr == nil {
			var row map[string]any
			if row, syncErr = a.usrGetIDE(ctx, uid); syncErr == nil && row != nil {
				if syncErr = host.ConfigureGateway(ctx, uid, username); syncErr == nil {
					syncErr = host.CodexPrepare(ctx, uid, username, true)
				}
			}
		}
		if syncErr != nil {
			if err := a.audit(ctx, nil, actor, "key.rotate.ide_sync_failed", username,
				"Key rotated; retry private environment setup. No credentials logged."); err != nil {
				return "", err
			}
		}
	}
	return secret, nil
}

// usrSetPubkey mirrors users.set_pubkey.
func (a *App) usrSetPubkey(ctx context.Context, uid int64, pubkey, actor string) error {
	pubkey, err := usrCleanPubkey(pubkey)
	if err != nil {
		return err
	}
	var job int64
	err = a.usrTx(ctx, func(c *sql.Conn) error {
		u, err := a.usrGetUser(ctx, c, uid)
		if err != nil {
			return err
		}
		if _, err := c.ExecContext(ctx, "UPDATE users SET ssh_pubkey=? WHERE id=?", pubkey, uid); err != nil {
			return err
		}
		if err := a.audit(ctx, c, actor, "user.pubkey", pyStr(u["username"]), ""); err != nil {
			return err
		}
		if pyStr(u["status"]) == "active" {
			fresh, err := a.usrGetUser(ctx, c, uid)
			if err != nil {
				return err
			}
			job, err = a.usrHookEnqueue(ctx, c, "user.pubkey_changed", fresh, "")
			return err
		}
		return nil
	})
	if err != nil {
		return err
	}
	if job != 0 {
		return a.usrHookDeliver(ctx, job)
	}
	return nil
}

// usrDeleteUser mirrors users.delete_user (pilot node tombstone semantics):
// with payment history, renewals are stopped first (abort, user
// untouched, unless the provider confirms), unfinished checkouts are
// cancelled, paid orders kept, the gateway key_id cleared and the row
// tombstoned; without billing the row is deleted.
func (a *App) usrDeleteUser(ctx context.Context, uid int64, actor string) (bool, error) {
	db := a.Store.DB
	billed := false
	if ok, err := usrTableExists(ctx, db, "payment_orders"); err != nil {
		return false, err
	} else if ok {
		row, err := usrRow(ctx, db, "SELECT 1 FROM payment_orders WHERE user_id=? LIMIT 1", uid)
		if err != nil {
			return false, err
		}
		billed = row != nil
	}
	u, err := a.usrGetUser(ctx, db, uid)
	if err != nil {
		return false, err
	}
	if pyStr(u["status"]) == "deleted" {
		return false, userErr("用户不存在")
	}
	username := pyStr(u["username"])
	invited := pyStr(u["status"]) == "invited"

	if billed {
		if _, err := UsrRenewals(a).StopRenewals(ctx, uid, actor, "user deleted", nil); err != nil {
			if isPaymentError(err) {
				return false, userErr("无法在支付渠道停止该用户的自动续费，用户未删除，请稍后重试。")
			}
			return false, err
		}
	}
	k, err := usrRow(ctx, db, "SELECT key_id FROM gateway_keys WHERE user_id=?", uid)
	if err != nil {
		return false, err
	}
	if k != nil && truthy(k["key_id"]) {
		if err := a.usrGW().RemoveKey(ctx, pyStr(k["key_id"])); err != nil {
			return false, err
		}
		// a retried delete must not ask the gateway for the key again
		if _, err := db.ExecContext(ctx, "UPDATE gateway_keys SET key_id=NULL, updated_at=? WHERE user_id=?", a.nowUnix(), uid); err != nil {
			return false, err
		}
	}
	if err := a.usrDeleteWorkspace(ctx, uid, username, actor); err != nil {
		return false, err
	}
	var job int64
	err = a.usrTx(ctx, func(c *sql.Conn) error {
		if !invited {
			var err error
			if job, err = a.usrHookEnqueue(ctx, c, "user.deleted", u, ""); err != nil {
				return err
			}
		}
		if billed {
			ts := a.nowUnix()
			if _, err := c.ExecContext(ctx, "UPDATE payment_orders SET state='cancelled',updated_at=? WHERE user_id=? AND state IN ('creating','checkout')", ts, uid); err != nil {
				return err
			}
			if _, err := c.ExecContext(ctx, "UPDATE gateway_keys SET key_id=NULL, updated_at=? WHERE user_id=?", ts, uid); err != nil {
				return err
			}
			if _, err := c.ExecContext(ctx, "UPDATE users SET status='deleted', username=?, email='', password_hash='', ssh_pubkey='', reason='deleted' WHERE id=?",
				fmt.Sprintf("deleted-%d-%d", uid, ts), uid); err != nil {
				return err
			}
			return a.audit(ctx, c, actor, "user.delete", username, "billing records kept; renewals stopped")
		}
		if err := usrNoteUserID(ctx, c, uid); err != nil {
			return err
		}
		if _, err := c.ExecContext(ctx, "DELETE FROM users WHERE id=?", uid); err != nil {
			return err
		}
		return a.audit(ctx, c, actor, "user.delete", username, "")
	})
	if err != nil {
		return billed, err
	}
	if job != 0 {
		if err := a.usrHookDeliver(ctx, job); err != nil {
			return billed, err
		}
	}
	return billed, nil
}

// usrDeleteStatsTables hold per-user statistics that go with the user
// (billing, metering ledger and audit records stay).
var usrDeleteStatsTables = []string{"api_origin_counts", "usage_snapshots", "metering_family_windows"}

// usrDeleteWorkspace removes what the user had on this server before the
// row goes (owner 2026-11-12: a delete used to leave the code-server unit
// and the Linux account behind). Every step is idempotent and audited, so
// a failed delete is simply run again:
//
//  1. the row is marked 'deleting' (the user can no longer sign in, and
//     the root worker accepts exactly this row);
//  2. the root worker's delete: code-server@u_<name> stopped and disabled,
//     processes killed, account and home removed (it re-checks the row);
//  3. the IDE route: the ide_access row and ide-hosts.json;
//  4. per-user statistics; desktop devices revoked.
//
// Without a worker (no server accounts on this node) step 2 is skipped
// and audited; any other worker failure stops the delete with the row
// left 'deleting', for a retry.
func (a *App) usrDeleteWorkspace(ctx context.Context, uid int64, username, actor string) error {
	db := a.Store.DB
	res, err := db.ExecContext(ctx, "UPDATE users SET status='deleting' WHERE id=? AND status<>'deleting'", uid)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n > 0 {
		if err := a.audit(ctx, nil, actor, "user.delete.started", username, ""); err != nil {
			return err
		}
	}
	if err := a.usrHost().DeleteSystemUser(ctx, username); err != nil {
		if usrNoServerAccounts(err) {
			if err := a.audit(ctx, nil, actor, "user.delete.account_skipped", username, err.Error()); err != nil {
				return err
			}
		} else {
			if err := a.audit(ctx, nil, actor, "user.delete.account_failed", username, err.Error()); err != nil {
				return err
			}
			return userErr("服务器上的账号和工作区还没删完，用户已停用。请稍后再点一次删除。")
		}
	} else if err := a.audit(ctx, nil, actor, "user.delete.account_removed", username, "code-server stopped and disabled; account and home removed"); err != nil {
		return err
	}
	if ok, err := usrTableExists(ctx, db, "ide_access"); err != nil {
		return err
	} else if ok {
		res, err := db.ExecContext(ctx, "DELETE FROM ide_access WHERE user_id=?", uid)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n > 0 {
			if err := a.WriteIDEHosts(ctx); err != nil {
				return err
			}
			if err := a.audit(ctx, nil, actor, "user.delete.ide_route_removed", username, ""); err != nil {
				return err
			}
		}
	}
	cleared := int64(0)
	for _, t := range usrDeleteStatsTables {
		ok, err := usrTableExists(ctx, db, t)
		if err != nil {
			return err
		}
		if !ok {
			continue
		}
		res, err := db.ExecContext(ctx, "DELETE FROM "+t+" WHERE user_id=?", uid)
		if err != nil {
			return err
		}
		n, _ := res.RowsAffected()
		cleared += n
	}
	if ok, err := usrTableExists(ctx, db, "desktop_devices"); err != nil {
		return err
	} else if ok {
		res, err := db.ExecContext(ctx, "UPDATE desktop_devices SET revoked_at=? WHERE user_id=? AND revoked_at IS NULL", a.nowUnix(), uid)
		if err != nil {
			return err
		}
		n, _ := res.RowsAffected()
		cleared += n
	}
	if cleared > 0 {
		return a.audit(ctx, nil, actor, "user.delete.stats_cleared", username, fmt.Sprintf("%d rows", cleared))
	}
	return nil
}

// usrNoServerAccounts: the node has no account worker (nothing of the
// user's on the server to remove), as opposed to a worker that failed.
func usrNoServerAccounts(err error) bool {
	var ie *I18nError
	if errors.As(err, &ie) && ie.Kind == "ProvisionError" {
		msg := ie.Error()
		return strings.Contains(msg, "provisioning is unavailable") || strings.Contains(msg, "worker_not_configured")
	}
	return false
}

// usrAdminRevealKey mirrors users.admin_reveal_key.
func (a *App) usrAdminRevealKey(ctx context.Context, uid int64, actor string) (string, error) {
	var blob []byte
	err := a.usrTx(ctx, func(c *sql.Conn) error {
		u, err := usrRow(ctx, c, "SELECT username FROM users WHERE id=?", uid)
		if err != nil {
			return err
		}
		if u == nil {
			return userErr("用户不存在")
		}
		k, err := usrRow(ctx, c, "SELECT secret_enc FROM gateway_keys WHERE user_id=?", uid)
		if err != nil {
			return err
		}
		if k == nil {
			return userErr("该用户还没有网关 key")
		}
		switch v := k["secret_enc"].(type) {
		case []byte:
			blob = v
		case string:
			blob = []byte(v)
		}
		return a.audit(ctx, c, actor, "key.reveal", pyStr(u["username"]), "管理员查看了 Key 明文")
	})
	if err != nil {
		return "", err
	}
	return a.Store.Decrypt(blob)
}

// ---------- guide.py ----------

// usrMailText mirrors guide.mail_text.
func (a *App) usrMailText(username, key, models string, ssh bool, portalURL, ideURL, ideTemp, lang string) string {
	gw := strings.TrimRight(a.Settings.GatewayPublicURL, "/")
	var lines []string
	if code := lang; code != "zh" && code != "" {
		lines = []string{mailf(code, "{user}, your {product} account is ready.", "user", username, "product", usrProductWord), "", mailf(code, "Portal: {url}", "url", portalURL),
			mailf(code, "Check your plan and expiry in the portal. Choose a usage method there.")}
		if ideURL != "" {
			lines = append(lines, "", mailf(code, "Web IDE: set an IDE password in the portal using your portal login password."),
				mailf(code, "Workspace: {url}", "url", ideURL), mailf(code, "Claude is configured by the platform; enable the extension in your workspace."))
		}
		lines = append(lines, "", mailf(code, "{product} OpenAI-compatible Base URL: {url}", "product", usrProductWord, "url", gw+"/v1"), mailf(code, "{product} API Key: {key}", "product", usrProductWord, "key", key),
			mailf(code, "Use this key only in compatible software allowed by your plan. Do not share it."))
	} else {
		lines = []string{username + "，你的 OpenWises 账号已开通。", "", "用户面板：" + portalURL,
			"登录后确认套餐和有效期，再选择使用方式。"}
		if ideURL != "" {
			lines = append(lines, "", "网页 IDE：先在用户面板验证登录密码，再自行设置 IDE 密码。",
				"工作台："+ideURL, "Claude 接入由平台配置，在工作台启用扩展即可。")
		}
		lines = append(lines, "", "OpenWises OpenAI 兼容地址："+gw+"/v1", "OpenWises API Key："+key,
			"只在套餐允许的软件中使用，不要分享 Key。")
	}
	return strings.Join(lines, "\n") + "\n"
}

// usrProvisionMessage mirrors guide.provision_message.
func (a *App) usrProvisionMessage(username, key, portalURL, lang string) string {
	gw := strings.TrimRight(a.Settings.GatewayPublicURL, "/")
	if lang == "en" {
		return "Hi " + username + ",\n\n" +
			"Your AI API account is ready. Keep your key safe, do not share it.\n\n" +
			"  Portal: " + portalURL + "\n" +
			"  Gateway: " + gw + "/v1\n" +
			"  API Key: " + key + "\n\n" +
			"3 steps:\n" +
			"1) Log in to the portal and change your password\n" +
			"2) For the web IDE, set your IDE password in the portal\n" +
			"3) For external software, open " + usrProductWord + " AI API in the portal\n\n" +
			"Quick test:\n" +
			"  curl " + gw + "/v1/models -H \"Authorization: Bearer " + key + "\"\n"
	}
	return username + "，你好：\n\n" +
		"你的 AI 接口账户已开通。请妥善保存下面的 key，不要发给别人。\n\n" +
		"  用户面板：" + portalURL + "\n" +
		"  OpenWises OpenAI 兼容地址：" + gw + "/v1\n" +
		"  OpenWises API Key：" + key + "\n\n" +
		"三步上手：\n" +
		"1）登录用户面板，确认套餐和有效期\n" +
		"2）网页 IDE：在面板自行设置 IDE 密码\n" +
		"3）外部软件：查看面板 OpenWises 接口服务\n\n" +
		"快速验证连通性：\n" +
		"  curl " + gw + "/v1/models -H \"Authorization: Bearer " + key + "\"\n"
}
