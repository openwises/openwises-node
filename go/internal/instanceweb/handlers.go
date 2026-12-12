package instanceweb

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"

	"openwises/platform/internal/nodeidentity"
)

func canonicalOrigin(s string) string { return identity.CanonicalHTTPSOrigin(s) }

// GET /
func (a *App) handleIndex(w http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
	if a.admin(r) != nil {
		return redirectResponse("/admin", 303), nil
	}
	u, sess, err := a.portalUser(r)
	if err != nil {
		return nil, err
	}
	if u != nil {
		return redirectResponse("/portal", 303), nil
	}
	if resp, ok, err := a.nodeEntry(r, sess); ok || err != nil {
		return resp, err
	}
	return a.landingPage(r, sess)
}

// landingPage is the node's public home (owner 2026-11-12, node_home.go):
// the node's name, region and status, one button to its plans on the main
// site, and 「用 OpenWises 账号登录」. No plans or prices on the node.
func (a *App) landingPage(r *http.Request, sess *OMap) (*response, error) {
	sess.SetDefault("csrf", a.Token(16))
	center := a.centerOrigin(r.Context())
	ctx := a.nodeHomeContext(r, center)
	ctx["ow_center"], ctx["buyer_sso_label"] = center, a.ssoLoginLabel(r)
	resp, err := a.render(r, "landing", sess, ctx)
	if err != nil {
		return nil, err
	}
	a.setSession(resp, sess)
	return resp, nil
}

// GET /lang/{code}
func (a *App) handleLang(w http.ResponseWriter, r *http.Request, p map[string]string) (*response, error) {
	code := p["code"] // already percent-decoded, as Starlette path params are
	// 1.0.16: the other site languages (vi fr de es id th) are kept in
	// ui_lang; the page language for the zh/en parts is then English.
	ui := ""
	if !a.Trans.Known(code) && SiteLanguage(code) {
		ui, code = code, "en"
	}
	if !a.Trans.Known(code) {
		code = a.Trans.Languages[0].Code
	}
	back := languageReturnPath(r.Header.Get("Referer"), a.Settings.BaseURL)
	resp := redirectResponse(back, 303)
	resp.setCookie("lang", code, cookieOpts{maxAge: intp(365 * 24 * 3600), path: "/", sameSite: "lax"})
	if ui != "" {
		resp.setCookie("ui_lang", ui, cookieOpts{maxAge: intp(365 * 24 * 3600), path: "/", sameSite: "lax"})
	} else if _, err := r.Cookie("ui_lang"); err == nil {
		resp.deleteCookie("ui_lang", a.Now(), cookieOpts{path: "/"})
	}
	return resp, nil
}

// POST /logout
func (a *App) handleLogout(w http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
	target := "/portal/login"
	if a.admin(r) != nil {
		target = "/admin/login"
	}
	a.ideSSOLogout(r.Context(), a.session(r))
	resp := redirectResponse(target, 303)
	resp.deleteCookie(sessionCookie, a.Now(), cookieOpts{path: "/"})
	return resp, nil
}

// GET /portal/login: 「用 OpenWises 账号登录」 only (node_signin.go).
func (a *App) handlePortalLoginPage(w http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
	u, sess, err := a.portalUser(r)
	if err != nil {
		return nil, err
	}
	if u != nil {
		return redirectResponse("/portal", 303), nil
	}
	if resp, ok, err := a.nodeEntry(r, sess); ok || err != nil {
		return resp, err
	}
	sess.SetDefault("csrf", a.Token(16))
	center := a.centerOrigin(r.Context())
	ctx := map[string]any{"who": a.tr(r, "用户"), "action": "/portal/login", "ow_center": center,
		"buyer_sso_label": a.ssoLoginLabel(r), "node_plans_url": a.nodeHomeContext(r, center)["node_plans_url"]}
	resp, err := a.render(r, "login", sess, ctx)
	if err != nil {
		return nil, err
	}
	a.setSession(resp, sess)
	return resp, nil
}

// POST /portal/login
func (a *App) handlePortalLogin(w http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
	c := r.Context()
	sess := a.session(r)
	form, err := a.form(r, sess)
	if err != nil {
		return nil, err
	}
	blocked, ip := a.throttled(r)
	if blocked {
		return a.redirect("/portal/login", sess, "", a.tr(r, "尝试次数太多，请 10 分钟后再试")), nil
	}
	username, _ := formGet(form, "username")
	name := strings.ToLower(strings.TrimSpace(username))
	var u map[string]any
	if strings.Contains(name, "@") {
		rows, err := a.Store.Rows(c, "SELECT * FROM users WHERE lower(trim(email))=? AND status NOT IN ('invited','deleted')", name)
		if err != nil {
			return nil, err
		}
		if len(rows) == 1 {
			u = rows[0]
		}
	} else {
		u, err = a.Store.Row(c, "SELECT * FROM users WHERE username=? AND status NOT IN ('invited','deleted')", name)
		if err != nil {
			return nil, err
		}
	}
	password, _ := formGet(form, "password")
	if u == nil || !checkPassword(password, pyStr(u["password_hash"])) {
		a.recordFail(ip)
		return a.redirect("/portal/login", sess, "", a.tr(r, "用户名或密码不对")), nil
	}
	buy := a.buyTarget(c, sess.Value("buy_offer"))
	if buy == "" {
		buy = a.ideReturn(sess)
	}
	ns := a.userSession(u)
	if v, _ := formGet(form, "remember"); v != "" {
		ns.Set("remember", int64(1))
	}
	if buy == "" {
		buy = "/portal"
	}
	return a.redirect(buy, ns, "", ""), nil
}

// GET /portal
func (a *App) handlePortal(w http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
	if a.DesktopResume != nil && a.DesktopResume(w, r) {
		return nil, nil
	}
	c := r.Context()
	u, s, err := a.portalUser(r)
	if err != nil {
		return nil, err
	}
	if u == nil {
		return redirectResponse("/portal/login", 303), nil
	}
	plan, err := a.Store.Row(c, "SELECT * FROM plans WHERE id=?", u["plan_id"])
	if err != nil {
		return nil, err
	}
	k, err := a.Store.Row(c, "SELECT * FROM gateway_keys WHERE user_id=?", u["id"])
	if err != nil {
		return nil, err
	}
	act, err := a.Store.Row(c, "SELECT MIN(created_at) AS m FROM audit_log WHERE action='user.activate' AND target=?", u["username"])
	if err != nil {
		return nil, err
	}
	now := a.nowUnix()
	apiUnavailable := ""
	exp, _ := toInt64(u["expires_at"])
	if pyStr(u["status"]) != "active" || (truthy(u["expires_at"]) && exp <= now) {
		apiUnavailable = a.tr(r, "账号当前不可用，请先续费或联系官方。")
	} else if k == nil || !truthy(k["key_id"]) || !truthy(k["secret_enc"]) {
		apiUnavailable = a.tr(r, "当前账号尚未配置可用的 OpenWises Key，请联系节点管理员。")
	}
	live, liveErr := []any{}, ""
	var usage []UsageRow
	if k != nil && truthy(k["key_id"]) {
		if a.Gateway == nil {
			err = ErrGatewayUnavailable
		} else {
			usage, err = a.Gateway.Usage(c, pyStr(k["key_id"]))
		}
		if err != nil {
			if !errors.Is(err, ErrGatewayUnavailable) {
				a.logf("instanceweb: gateway usage: %v", err)
			}
			usage, liveErr = nil, a.tr(r, "暂时读不到用量，请稍后刷新")
		}
		for _, row := range usage {
			live = append(live, row.templateMap())
		}
	}
	models := ""
	if plan != nil {
		models = pyStr(plan["models"])
	}
	ssh := effectiveSSH(u, plan) && a.Settings.SSHEnabled
	g := a.guideContext(pyStr(u["username"]), "<你的 key>", models, ssh)
	ugroup := "all"
	if v, ok := u["ugroup"]; ok {
		ugroup = pyStr(v)
	}
	if gm := pyStr(g["models"]); ugroup != "all" && gm != "" {
		kw := map[string][]string{"claude": {"claude"}, "openai": {"gpt", "o1", "o3"}, "gemini": {"gemini"}}[ugroup]
		var filtered []string
		for _, m := range strings.Fields(gm) {
			for _, word := range kw {
				if strings.Contains(strings.ToLower(m), word) {
					filtered = append(filtered, m)
					break
				}
			}
		}
		if len(filtered) > 0 {
			g["models"] = strings.Join(filtered, " ")
			g["example_model"] = strings.ReplaceAll(filtered[0], "*", "")
		}
	}
	pub := strings.TrimSpace(pyStr(u["ssh_pubkey"]))
	needsPubkey := ssh && (ugroup == "claude" || ugroup == "all") && pub == ""
	fp := ""
	if pub != "" {
		fp = pubkeyFingerprint(pyStr(u["ssh_pubkey"]))
	}
	ide := map[string]any(nil)
	if a.Settings.IDEEnabled && a.IDE != nil {
		ide, err = a.IDE.Info(c, u)
		if err != nil {
			return nil, err
		}
		if ide != nil && pyStr(u["status"]) == "active" {
			id, _ := toInt64(u["id"])
			a.ensureStartupExtension(id, pyStr(u["username"]), false)
		}
	}
	// Seat expiry (seat_expiry.go): grace notice / expiry and deletion date.
	graceNote, endedNote := a.seatNotice(c, u, a.lang(r) == "en")
	if endedNote != "" {
		apiUnavailable = endedNote
	}
	desktop := a.desktopProfile(u, plan, now)
	launch := ""
	if origin := canonicalOrigin(a.Settings.BaseURL); a.Settings.DesktopPairing && origin != "" {
		launch = legacyDesktopScheme + "://connect?" + pyURLEncode([][2]string{{"site", origin}})
	}
	uid, _ := toInt64(u["id"])
	var codexUsage []UsageRow
	if k != nil && truthy(k["key_id"]) && liveErr == "" {
		codexUsage = usage
	}
	codex := a.Codex.Public(c, uid, codexUsage, liveErr != "", a.lang(r))
	extra := map[string]any{"api_access": a.userAPIAccess(c, uid)}
	if graceNote != "" && s.Value("flash") == nil {
		extra["flash"] = graceNote
	}
	return a.render(r, "portal", s, mergeCtx(extra, map[string]any{"u": u, "plan": plan, "key": nil, "live": live,
		"live_err": liveErr, "g": g, "now": now, "activated_at": act["m"], "api_unavailable": apiUnavailable,
		"notice_days": int64(a.Settings.ExpiringNoticeDays), "ugroup": ugroup, "needs_pubkey": needsPubkey,
		"pubkey_fp": fp, "ide": ide, "ide_sso": a.ideSSOOn(), "desktop": desktop, "desktop_launch": launch, "vscode_launch": a.vscodeLaunch(), "codex_state": codex, "ide_files": ide != nil && a.WorkspaceFiles != nil,
		"desktop_only": a.PortalDesktopOnly && !a.userAllMethods(c, uid)}))
}

// mergeCtx returns b with a's keys added.
func mergeCtx(a, b map[string]any) map[string]any {
	for k, v := range a {
		b[k] = v
	}
	return b
}

// GET /portal/billing
func (a *App) handleBilling(w http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
	c := r.Context()
	user, sess, err := a.portalUser(r)
	if err != nil {
		return nil, err
	}
	var offerParam any
	if v, ok := r.URL.Query()["offer"]; ok && len(v) > 0 {
		offerParam = v[len(v)-1] // Starlette QueryParams.get returns the last value
	}
	chosen := a.buyOfferID(c, offerParam)
	if user == nil {
		sess = a.session(r)
		if chosen > 0 {
			sess.Set("buy_offer", chosen)
		}
		resp := redirectResponse("/portal/login", 303)
		a.setSession(resp, sess)
		return resp, nil
	}
	enabled, err := a.enabledOffers(c)
	if err != nil {
		return nil, err
	}
	offers := enabled
	if chosen > 0 {
		var only []map[string]any
		for _, o := range enabled {
			if n, _ := toInt64(o["id"]); n == chosen {
				only = append(only, o)
			}
		}
		if len(only) > 0 {
			offers = only
		}
	}
	uid, _ := toInt64(user["id"])
	orders, err := a.orders(c, uid)
	if err != nil {
		return nil, err
	}
	subs, err := a.subscriptions(c, uid)
	if err != nil {
		return nil, err
	}
	return a.render(r, "portal_billing", sess, map[string]any{"u": user, "payments": a.paymentsPublic(c),
		"offers": withDisplayNames(offers, a.lang(r)), "orders": orders, "subscriptions": subs,
		"platform_offers": a.platformOffers(c)})
}

func oauthCookie(secure bool) cookieOpts {
	return cookieOpts{maxAge: intp(600), httpOnly: true, secure: true, sameSite: "lax", path: "/portal/oauth"}
}

// POST /portal/oauth/{provider}/start
func (a *App) handleOAuthStart(w http.ResponseWriter, r *http.Request, p map[string]string) (*response, error) {
	c := r.Context()
	provider := p["provider"]
	sess := a.session(r)
	if _, err := a.form(r, sess); err != nil {
		return nil, err
	}
	blocked, ip := a.throttled(r)
	if blocked {
		return a.redirect("/portal/login", sess, "", a.tr(r, "尝试次数太多，请稍后再试")), nil
	}
	a.recordFail(ip)
	target, browser, err := a.oauthBegin(c, provider)
	var le LoginError
	if errors.As(err, &le) {
		return a.redirect("/portal/login", sess, "", a.emsg(r, le)), nil
	}
	if err != nil {
		return nil, err
	}
	resp := redirectResponse(target, 303)
	resp.setCookie("apl_oauth_browser", browser, oauthCookie(true))
	// The strict app cookie is not sent on the cross-site callback, so the
	// chosen offer rides with the OAuth flow cookie (same path, lax, signed).
	if a.buyOfferID(c, sess.Value("buy_offer")) > 0 {
		carry := NewOMap()
		carry.Set("offer", sess.Value("buy_offer"))
		val, err := a.Signer.Dumps(carry, a.nowUnix())
		if err != nil {
			return nil, err
		}
		resp.setCookie("apl_oauth_buy", val, oauthCookie(true))
	}
	resp.header.Set("Cache-Control", "no-store")
	resp.header.Set("Referrer-Policy", "no-referrer")
	return resp, nil
}

// oauthBuyOffer mirrors web._oauth_buy_offer.
func (a *App) oauthBuyOffer(r *http.Request) any {
	ck, err := r.Cookie("apl_oauth_buy")
	if err != nil || ck.Value == "" {
		return nil
	}
	v, err := a.Signer.Loads(ck.Value, 600, a.nowUnix())
	if err != nil {
		return nil
	}
	if m, ok := v.(*OMap); ok {
		return m.Value("offer")
	}
	return nil
}

// GET /portal/oauth/{provider}/callback
func (a *App) handleOAuthCallback(w http.ResponseWriter, r *http.Request, p map[string]string) (*response, error) {
	c := r.Context()
	provider := p["provider"]
	carried := a.oauthBuyOffer(r)
	if !truthy(carried) {
		carried = a.session(r).Value("buy_offer")
	}
	buy := a.buyTarget(c, carried)
	if buy == "" {
		buy = a.ideReturn(a.session(r))
	}
	q := r.URL.Query()
	code, codeSet := lastQuery(q, "code")
	state, _ := lastQuery(q, "state")
	browser := ""
	if ck, err := r.Cookie("apl_oauth_browser"); err == nil {
		browser = ck.Value
	}
	var resp *response
	user, err := a.oauthFinish(c, provider, code, state, browser, codeSet)
	var le LoginError
	switch {
	case errors.As(err, &le):
		resp = a.redirect("/portal/login", NewOMap(), "", a.emsg(r, le))
	case err != nil:
		return nil, err
	default:
		if buy == "" {
			buy = "/portal"
		}
		resp = a.redirect(buy, a.userSession(user), "", "")
	}
	opts := cookieOpts{path: "/portal/oauth", secure: true, httpOnly: true, sameSite: "lax"}
	resp.deleteCookie("apl_oauth_browser", a.Now(), opts)
	resp.deleteCookie("apl_oauth_buy", a.Now(), opts)
	resp.header.Set("Cache-Control", "no-store")
	resp.header.Set("Referrer-Policy", "no-referrer")
	return resp, nil
}

func lastQuery(q url.Values, k string) (string, bool) {
	v, ok := q[k]
	if !ok || len(v) == 0 {
		return "", false
	}
	return v[len(v)-1], true
}

// vscodeLaunch is the portal 「在本机 VS Code 中打开」 link: OpenWises Desktop
// connects to this node, writes its managed ~/.ssh/config block and opens
// VS Code there (owner 2026-11-14: one click, no request to the operator).
func (a *App) vscodeLaunch() string {
	origin := canonicalOrigin(a.Settings.BaseURL)
	if origin == "" {
		return "https://openwises.com/desktop/"
	}
	return legacyDesktopScheme + "://connect?" + pyURLEncode([][2]string{{"site", origin}, {"open", "vscode"}})
}

// userAllMethods: an enterprise account (centre flag, see portal_sso.go)
// sees every way in, as with PLATFORM_PORTAL_ALL_METHODS.
func (a *App) userAllMethods(ctx context.Context, uid int64) bool {
	v, ok, _ := a.Store.KVGet(ctx, kvPortalAllMethods(uid))
	return ok && v == "1"
}
