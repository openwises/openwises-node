package instanceweb

import (
	"errors"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"text/template"
)

// web.py admin routes of the "admin auth and settings" area: admin login,
// initial password, own password, administrator accounts, /admin/status,
// /admin/audit, mail / login / simple-mode / payments settings and the
// payment-order fulfillment action.

func init() {
	registerRoutes(
		route{methods("GET"), exact("/admin/login"), (*App).admLoginPage},
		route{methods("POST"), exact("/admin/login"), (*App).admLogin},
		route{methods("POST"), exact("/admin/init-password"), (*App).admInitPassword},
		route{methods("GET"), exact("/admin/status"), (*App).admStatus},
		route{methods("GET"), exact("/admin/audit"), (*App).admAudit},
		route{methods("GET"), exact("/admin/settings/smtp"), (*App).admSMTPPage},
		route{methods("POST"), exact("/admin/settings/smtp"), (*App).admSMTPSave},
		route{methods("POST"), exact("/admin/settings/smtp/test"), (*App).admSMTPTest},
		route{methods("GET"), exact("/admin/settings/login"), (*App).admLoginSettingsPage},
		route{methods("POST"), exact("/admin/settings/login"), (*App).admLoginSettingsSave},
		route{methods("POST"), exact("/admin/settings/simple"), (*App).admSimpleMode},
		route{methods("GET"), exact("/admin/settings/payments"), (*App).admPaymentsPage},
		route{methods("POST"), exact("/admin/settings/payments"), (*App).admPaymentsSave},
		route{methods("POST"), pattern("/admin/payment-orders/{ident}/fulfill"), (*App).admPaymentFulfill},
	)
	templateFuncHooks = append(templateFuncHooks, admTemplateFuncs)
}

// admTemplateFuncs: Jinja filters used by this area's templates. None
// returns Safe.
func admTemplateFuncs(_ *Renderer, _ string) template.FuncMap {
	return template.FuncMap{
		// "length" is provided by usr_render.go (same semantics).
		// Jinja round(value, precision) with method "common" = Python round().
		"round": func(v any, prec int) float64 { f, _ := toFloatIf(v); return admRound(f, prec) },
		// trend|map(attribute=i)|max
		"adm_colmax": func(rows any, col int) any {
			var best any
			list, _ := rows.([]any)
			for _, r := range list {
				v := at(r, int64(col))
				if best == nil || pyCmp(v, best) > 0 {
					best = v
				}
			}
			return best
		},
		// s[n:]
		"adm_from": func(s any, n int) string {
			r := []rune(pyStr(s))
			if n > len(r) {
				return ""
			}
			return string(r[n:])
		},
	}
}

// admRender mirrors web._render's admin-only part (the update banner),
// then the shared render.
func (a *App) admRender(r *http.Request, page string, sess *OMap, ctx map[string]any) (*response, error) {
	if sess.Str("role") == "admin" {
		if _, ok := ctx["update_rel"]; !ok {
			ctx["update_rel"], ctx["update_pending"] = a.admUpdateBanner(r.Context())
		}
	}
	return a.render(r, page, sess, ctx)
}

func (a *App) admForm(r *http.Request, sess *OMap) (admForm, error) {
	f, err := a.form(r, sess)
	return admForm(f), err
}

// ---------- login ----------

// GET /admin/login
// Only the main site's owner sign-in (admin_sso.go); the local admin
// password form is retired (node_signin.go).
func (a *App) admLoginPage(_ http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
	c := r.Context()
	sess := a.session(r)
	sess.SetDefault("csrf", a.Token(16))
	resp, err := a.admRender(r, "login", sess, map[string]any{"who": a.tr(r, "管理员"), "action": "/admin/login",
		"sso_login": a.nodeSSOReady(c), "sso_login_label": a.ssoLoginLabel(r), "ow_center": a.centerOrigin(c)})
	if err != nil {
		return nil, err
	}
	a.setSession(resp, sess)
	return resp, nil
}

// POST /admin/login
func (a *App) admLogin(_ http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
	c := r.Context()
	if err := a.admEnsureAdmins(c); err != nil {
		return nil, err
	}
	sess := a.session(r)
	form, err := a.admForm(r, sess)
	if err != nil {
		return nil, err
	}
	blocked, ip := a.throttled(r)
	if blocked {
		return a.redirect("/admin/login", sess, "", a.tr(r, "尝试次数太多，请 10 分钟后再试")), nil
	}
	username := admStrip(form.str("username"))
	row, reason, err := a.admAuthenticate(c, username, form.str("password"))
	if err != nil {
		return nil, err
	}
	if row == nil {
		a.recordFail(ip)
		actor := username
		if actor == "" {
			actor = "?"
		}
		if err := a.audit(c, nil, actor, "admin.login_failed", ip, reason); err != nil {
			return nil, err
		}
		msg := "用户名或密码不对"
		switch reason {
		case "locked":
			msg = "登录失败次数太多，该账号已锁定 15 分钟，请稍后再试"
		case "disabled":
			msg = "该管理员账号已停用，请联系其他管理员"
		case "expired":
			msg = "管理员初始密码已过期，请重新生成。"
		}
		return a.redirect("/admin/login", sess, "", a.tr(r, msg)), nil
	}
	if err := a.audit(c, nil, pyStr(row["username"]), "admin.login", ip, ""); err != nil {
		return nil, err
	}
	now := a.nowUnix()
	ns := NewOMap()
	ns.Set("role", "admin")
	ns.Set("admin_id", row["id"])
	ns.Set("admin_user", row["username"])
	ns.Set("csrf", a.Token(16))
	ns.Set("iat", now)
	ns.Set("seen", now)
	ns.Set("login_at", now)
	rev, err := a.admRevision(c, row["id"])
	if err != nil {
		return nil, err
	}
	ns.Set("admin_rev", rev)
	if form.str("remember") != "" {
		ns.Set("remember", int64(1))
	}
	if truthy(row["must_change"]) {
		ns.Set("must_change", int64(1))
		return a.redirect("/admin/password", ns, "", ""), nil
	}
	return a.redirect("/admin", ns, "", ""), nil
}

// POST /admin/init-password
func (a *App) admInitPassword(_ http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
	c := r.Context()
	sess := a.session(r)
	if _, err := a.admForm(r, sess); err != nil {
		return nil, err
	}
	blocked, ip := a.throttled(r)
	if blocked {
		return a.redirect("/admin/login", sess, "", a.tr(r, "尝试次数太多，请 10 分钟后再试")), nil
	}
	pw, err := a.admGenerateInitial(c)
	if err != nil {
		return nil, err
	}
	if pw == "" {
		a.recordFail(ip)
		return a.redirect("/admin/login", sess, "", a.tr(r, "管理员密码已经生成过了，请用生成的初始密码登录；如果没保存到，请联系部署人员在服务器上重置")), nil
	}
	if err := a.audit(c, nil, "admin", "admin.password_generated", ip, ""); err != nil {
		return nil, err
	}
	sess.SetDefault("csrf", a.Token(16))
	return a.admRender(r, "login", sess, map[string]any{"who": a.tr(r, "管理员"), "action": "/admin/login",
		"need_user": true, "configured": true, "generated_pw": pw, "admin_state": "initial", "initial_left_h": int64(24)})
}

// The admin's own password page is retired (owner 2026-11-12, one account:
// node_signin.go sends /admin/password to /admin).

// ---------- administrator accounts ----------

// admPathInt mirrors FastAPI's `aid: int` path parameter (pydantic lax
// int from str: surrounding whitespace, sign, single underscores between
// digits and an all-zero fraction are accepted).
var admPathIntRE = regexp.MustCompile(`^[+-]?\d+(_\d+)*(\.0+)?$`)

func admPathInt(raw, name string) (int64, *response) {
	s := strings.TrimSpace(raw)
	if admPathIntRE.MatchString(s) {
		if n, ok := pyInt(strings.SplitN(s, ".", 2)[0]); ok {
			return n, nil
		}
	}
	e := NewOMap()
	e.Set("type", "int_parsing")
	e.Set("loc", []any{"path", name})
	e.Set("msg", "Input should be a valid integer, unable to parse string as an integer")
	e.Set("input", raw)
	body := NewOMap()
	body.Set("detail", []any{e})
	return 0, jsonResponse(422, body)
}

// ---------- read-only pages ----------

// GET /admin/status
func (a *App) admStatus(_ http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
	c := r.Context()
	s, resp := a.needAdmin(r)
	if resp != nil {
		return resp, nil
	}
	gw := admOf(a).stats
	if gw == nil {
		gw = admUnwiredStats{}
	}
	ok := gw.Healthy(c)
	var provs any
	provText, provErr := gw.Providers(c)
	if provErr != nil {
		provs = a.tr(r, "暂不可用")
	} else {
		provs = provText
	}
	summary := func(period string) map[string]any {
		u, err := gw.UsageSummary(c, period)
		if err != nil {
			u = AdmUsageSummary{}
		}
		return u.templateMap()
	}
	today, w7, d30 := summary("today"), summary("7d"), summary("30d")
	trend := []any{}
	var trendUnknown any
	if rows, unknown, err := gw.UsageDaily(c, 7); err == nil {
		for _, d := range rows {
			trend = append(trend, []any{d.Day, d.Requests, d.Tokens, d.Cost})
		}
		if unknown != nil {
			m := map[string]any{}
			for k, v := range unknown {
				m[k] = v
			}
			trendUnknown = m
		}
	}
	keys, kerr := gw.KeyUsageAll(c)
	keysList := []any{}
	for _, k := range keys {
		wins := []any{}
		for _, w := range k.Windows {
			wins = append(wins, map[string]any{"period_code": w.PeriodCode, "period": w.Period, "window": w.Window,
				"tokens_used": w.TokensUsed, "tokens_cap": w.TokensCap, "cost_used": w.CostUsed, "cost_cap": w.CostCap})
		}
		keysList = append(keysList, map[string]any{"name": k.Name, "measurement_state": k.MeasurementState, "windows": wins})
	}
	ups, err := a.Store.Rows(c, "SELECT * FROM upstreams ORDER BY created_at")
	if err != nil {
		return nil, err
	}
	alerts, err := a.Store.Rows(c, "SELECT * FROM hook_jobs WHERE status='failed' ORDER BY id DESC")
	if err != nil {
		return nil, err
	}
	count := func(q string) (int64, error) {
		row, err := a.Store.Row(c, q)
		if err != nil {
			return 0, err
		}
		n, _ := toInt64(row["n"])
		return n, nil
	}
	pending, err := count("SELECT COUNT(*) AS n FROM hook_jobs WHERE status='pending'")
	if err != nil {
		return nil, err
	}
	total, err := count("SELECT COUNT(*) AS n FROM users WHERE status!='deleted'")
	if err != nil {
		return nil, err
	}
	active, err := count("SELECT COUNT(*) AS n FROM users WHERE status='active'")
	if err != nil {
		return nil, err
	}
	hook := ""
	if a.Settings.Env != nil {
		parts, err := admShlexSplit(strings.TrimSpace(a.Settings.Env("PLATFORM_HOOK_CMD")))
		if err != nil {
			return nil, err
		}
		hook = strings.Join(parts, " ")
	}
	ctx := map[string]any{"gw_ok": ok, "provs": provs, "ups": rowsList(ups), "alerts": rowsList(alerts), "pending": pending,
		"hook_cmd": hook, "smtp": a.mailConfigured(c), "gw_url": a.Settings.GatewayPublicURL,
		"today": today, "w7": w7, "d30": d30, "trend": trend,
		"keys_usage": keysList, "keys_usage_available": kerr == nil, "user_total": total, "user_active": active}
	if trendUnknown != nil {
		ctx["trend_unknown"] = trendUnknown
	}
	en := a.lang(r) == "en"
	a.overviewUpstreams(c, en, provText, provErr, ctx)
	if err := a.overviewLimits(c, en, a.uiCookieLang(r), ctx); err != nil {
		a.logf("instance: overview limits: %v", err)
		ctx["limits_err"] = true
	}
	if a.PlatformCheckout == PlatformCheckoutAuto && !a.Settings.IDEEnabled {
		hint := "已开启平台收款，但云端工作区未开启：开启云端工作区后，主站才会展示并出售本节点的席位。"
		if a.lang(r) == "en" {
			hint = "Platform checkout is on, but the cloud workspace is off: the main site lists and sells this node's seats only after you turn on the cloud workspace."
		}
		ctx["market_ide_hint"] = hint
	}
	a.reserveContext(r, ctx)
	ctx["job_warnings"] = a.jobConfigWarnings()
	return a.admRender(r, "admin_status", s, ctx)
}

// GET /admin/audit
func (a *App) admAudit(_ http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
	c := r.Context()
	s, resp := a.needAdmin(r)
	if resp != nil {
		return resp, nil
	}
	q, _ := lastQuery(r.URL.Query(), "q")
	var rows []map[string]any
	var err error
	if q != "" {
		like := "%" + q + "%"
		rows, err = a.Store.Rows(c, "SELECT * FROM audit_log WHERE actor LIKE ? OR action LIKE ? OR target LIKE ? OR detail LIKE ? "+
			"ORDER BY id DESC LIMIT 500", like, like, like, like)
	} else {
		rows, err = a.Store.Rows(c, "SELECT * FROM audit_log ORDER BY id DESC LIMIT 500")
	}
	if err != nil {
		return nil, err
	}
	lang := a.lang(r)
	for _, row := range rows {
		row["detail"] = a.admTranslateAuditDetail(row["detail"], lang)
	}
	return a.admRender(r, "admin_audit", s, map[string]any{"rows": rowsList(rows), "q": q})
}

// ---------- mail settings ----------

// GET /admin/settings/smtp
func (a *App) admSMTPPage(_ http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
	s, resp := a.needAdmin(r)
	if resp != nil {
		return resp, nil
	}
	return a.admRender(r, "admin_smtp", s, map[string]any{"mail": a.admMailPublic(r.Context())})
}

// POST /admin/settings/smtp
func (a *App) admSMTPSave(_ http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
	c := r.Context()
	s, resp := a.needAdmin(r)
	if resp != nil {
		return resp, nil
	}
	form, err := a.admForm(r, s)
	if err != nil {
		return nil, err
	}
	if form.str("section") == "delivery" {
		v := "0"
		if form.str("enabled") == "1" {
			v = "1"
		}
		if err := a.Store.KVSet(c, "mail_delivery_enabled", v, a.nowUnix()); err != nil {
			return nil, err
		}
		state := "disabled"
		if a.admMailDeliveryEnabled(c) {
			state = "enabled"
		}
		if err := a.audit(c, nil, actorOf(s), "mail.delivery.toggle", state, ""); err != nil {
			return nil, err
		}
		return a.redirect("/admin/settings/smtp", s, a.tr(r, "邮件发送开关已保存"), ""), nil
	}
	kind, err := a.admMailSave(c, form)
	var ve admMailValueError
	if errors.As(err, &ve) {
		return a.redirect("/admin/settings/smtp", s, "", a.tr(r, ve.msg)), nil
	}
	if err != nil {
		return nil, err
	}
	if err := a.Store.KVSet(c, "mail_delivery_enabled", "1", a.nowUnix()); err != nil {
		return nil, err
	}
	if err := a.audit(c, nil, actorOf(s), "mail.provider.set", kind, "encrypted credentials; values redacted"); err != nil {
		return nil, err
	}
	return a.redirect("/admin/settings/smtp", s, a.tr(r, "邮件服务商配置已保存。"), ""), nil
}

// POST /admin/settings/smtp/test (sending goes through App.Mail =
// mailer.send; nil behaves like an unconfigured mailer: (False, "")).
func (a *App) admSMTPTest(_ http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
	c := r.Context()
	s, resp := a.needAdmin(r)
	if resp != nil {
		return resp, nil
	}
	form, err := a.admForm(r, s)
	if err != nil {
		return nil, err
	}
	to := admStrip(form.str("to"))
	if to == "" || !strings.Contains(to, "@") {
		return a.redirect("/admin/settings/smtp", s, "", a.tr(r, "请填写有效的测试邮箱地址。")), nil
	}
	sent, errText := false, ""
	if a.Mail != nil {
		sent, errText = a.Mail.Send(c, to, "【测试】OpenWises 邮件配置", "This is an OpenWises mail provider test. Please confirm receipt.", "")
	}
	detail := "ok"
	if !sent {
		detail = "fail: " + admRunePrefix(errText, 100)
	}
	if err := a.audit(c, nil, actorOf(s), "smtp.test", to, detail); err != nil {
		return nil, err
	}
	if sent {
		return a.redirect("/admin/settings/smtp", s, a.trf(r, "测试邮件已发送到 {to}，请查收。", "to", to), ""), nil
	}
	if errText == "" {
		errText = "邮件服务商未配置"
	}
	return a.redirect("/admin/settings/smtp", s, "", a.trf(r, "发送失败：{err}", "err", a.tr(r, errText))), nil
}

// ---------- login settings ----------

// GET /admin/settings/login
func (a *App) admLoginSettingsPage(_ http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
	s, resp := a.needAdmin(r)
	if resp != nil {
		return resp, nil
	}
	return a.admRender(r, "admin_login_settings", s, map[string]any{"login_config": a.admLoginPublic(r.Context())})
}

// POST /admin/settings/login
func (a *App) admLoginSettingsSave(_ http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
	c := r.Context()
	s, resp := a.needAdmin(r)
	if resp != nil {
		return resp, nil
	}
	form, err := a.admForm(r, s)
	if err != nil {
		return nil, err
	}
	switch {
	case form.str("section") == "security":
		err = a.admSecuritySave(c, form)
	case form.str("provider") != "":
		err = a.admLoginSaveProvider(c, form.str("provider"), form)
	default:
		err = a.admLoginSaveSettings(c, form)
	}
	var se admSecurityError
	var le LoginError
	switch {
	case errors.As(err, &se):
		return a.redirect("/admin/settings/login", s, "", a.tr(r, se.msg)), nil
	case errors.As(err, &le):
		return a.redirect("/admin/settings/login", s, "", a.tr(r, le.Msg)), nil
	case err != nil:
		return nil, err
	}
	if err := a.audit(c, nil, actorOf(s), "portal.login.settings", "Google/GitHub/email", "encrypted configuration; values redacted"); err != nil {
		return nil, err
	}
	return a.redirect("/admin/settings/login", s, a.tr(r, "登录配置已保存。"), ""), nil
}

// POST /admin/settings/simple
func (a *App) admSimpleMode(_ http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
	c := r.Context()
	s, resp := a.needAdmin(r)
	if resp != nil {
		return resp, nil
	}
	if _, err := a.admForm(r, s); err != nil {
		return nil, err
	}
	if err := a.admSimpleModeApply(c); err != nil {
		return nil, err
	}
	if err := a.audit(c, nil, actorOf(s), "onboarding.simple_mode", "invite-only; mail/OAuth/registration disabled; credentials preserved", ""); err != nil {
		return nil, err
	}
	return a.redirect("/admin", s, a.tr(r, "已切换邀请开通：创建用户后私发邀请链接即可；原邮件与第三方凭据已保留。"), ""), nil
}

// ---------- payments ----------

// GET /admin/settings/payments
func (a *App) admPaymentsPage(_ http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
	c := r.Context()
	s, resp := a.needAdmin(r)
	if resp != nil {
		return resp, nil
	}
	plans, err := a.Store.Rows(c, "SELECT id,name FROM plans ORDER BY id")
	if err != nil {
		return nil, err
	}
	offers, err := a.offers(c)
	if err != nil {
		return nil, err
	}
	orders, err := a.admAllOrders(c)
	if err != nil {
		return nil, err
	}
	// 「仅分配」 (centre 87): an assign-only plan's offer has no price and is
	// never on sale.
	for _, o := range offers {
		if amt, _ := toInt64(o["amount"]); amt == 0 && !truthy(o["enabled"]) {
			o["assign_only"] = true
		}
	}
	return a.admRender(r, "admin_payments", s, map[string]any{"payments": a.paymentsPublic(c), "offers": asList(offers),
		"orders": orders, "plans": rowsList(plans), "plan_visibility": a.planVisibility(c)})
}

// POST /admin/settings/payments
func (a *App) admPaymentsSave(_ http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
	c := r.Context()
	s, resp := a.needAdmin(r)
	if resp != nil {
		return resp, nil
	}
	form, err := a.admForm(r, s)
	if err != nil {
		return nil, err
	}
	switch form.str("section") {
	case "offer":
		err = a.admPaySaveOffer(c, form)
	case "display":
		err = a.admPaySavePlanVisibility(c, form)
	default:
		err = a.admPaySaveProvider(c, form.str("provider"), form)
	}
	if err != nil {
		if isPaymentError(err) {
			return a.redirect("/admin/settings/payments", s, "", a.emsgAny(r, err)), nil
		}
		return nil, err
	}
	target := "None" // str(None) when neither field is present
	if v := form.str("section"); v != "" {
		target = v
	} else if v, ok := form.get("provider"); ok {
		target = v
	}
	if err := a.audit(c, nil, actorOf(s), "payments.settings", target, "credentials redacted; no payment created"); err != nil {
		return nil, err
	}
	a.publicOffersChanged(c)
	return a.redirect("/admin/settings/payments", s, a.tr(r, "已保存"), ""), nil
}

// POST /admin/payment-orders/{ident}/fulfill
func (a *App) admPaymentFulfill(_ http.ResponseWriter, r *http.Request, p map[string]string) (*response, error) {
	s, resp := a.needAdmin(r)
	if resp != nil {
		return resp, nil
	}
	if _, err := a.admForm(r, s); err != nil {
		return nil, err
	}
	if _, err := a.admFulfillReview(r.Context(), p["ident"], actorOf(s)); err != nil {
		if isPaymentError(err) {
			return a.redirect("/admin/settings/payments", s, "", a.emsgAny(r, err)), nil
		}
		return nil, err
	}
	return a.redirect("/admin/settings/payments", s, a.tr(r, "已按核验订单补发有效期"), ""), nil
}

// admRound mirrors Python round(x, n) for floats (correctly rounded
// decimal, ties to even on the exact binary value).
func admRound(f float64, prec int) float64 {
	v, err := strconv.ParseFloat(strconv.FormatFloat(f, 'f', prec, 64), 64)
	if err != nil {
		return f
	}
	return v
}
