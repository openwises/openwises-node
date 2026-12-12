package instanceweb

import (
	"errors"
	"net/http"
)

// HTTP handlers of the portal IDE, key and SSH area (web.py):
// POST /portal/key/current, /portal/ide/password, /portal/ide/claude/prepare,
// /portal/ssh-key, /portal/ide/codex/prepare and GET /portal/ide/ai/status.

func init() {
	registerRoutes(
		route{methods("POST"), exact("/portal/key/current"), (*App).idePortalCurrentKey},
		route{methods("POST"), exact("/portal/ide/password"), (*App).idePortalPassword},
		route{methods("POST"), exact("/portal/ide/claude/prepare"), (*App).idePortalClaudePrepare},
		route{methods("POST"), exact("/portal/ssh-key"), (*App).idePortalSSHKey},
		route{methods("GET"), exact("/portal/ide/ai/status"), (*App).idePortalAIStatus},
		route{methods("POST"), exact("/portal/ide/codex/prepare"), (*App).idePortalCodexPrepare},
	)
}

func ideJSON(status int, v any, headers [][2]string) *response {
	resp := jsonResponse(status, v)
	for _, h := range headers {
		resp.header.Set(h[0], h[1])
	}
	return resp
}

func ideErrorBody(msg string) *OMap {
	m := NewOMap()
	m.Set("error", msg)
	return m
}

// idePortalCurrentKey mirrors portal_current_key.
func (a *App) idePortalCurrentKey(_ http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
	headers := [][2]string{{"Cache-Control", "no-store, private"}, {"Pragma", "no-cache"}, {"Vary", "Cookie"}}
	u, s, err := a.portalUser(r)
	if err != nil {
		return nil, err
	}
	if u == nil {
		return ideJSON(401, ideErrorBody(a.tr(r, "请先登录自己的账号。")), headers), nil
	}
	if _, err := a.form(r, s); err != nil {
		var perm errPermission
		if errors.As(err, &perm) {
			return ideJSON(403, ideErrorBody(a.tr(r, perm.msg)), headers), nil
		}
		return nil, err
	}
	key, err := a.ideRevealOwnKey(r.Context(), usrInt(u["id"]))
	if err != nil {
		if usrIsUserErr(err) {
			return ideJSON(403, ideErrorBody(a.emsgAny(r, err)), headers), nil
		}
		return nil, err
	}
	body := NewOMap()
	body.Set("key", key)
	return ideJSON(200, body, headers), nil
}

// idePortalPassword mirrors portal_ide_password.
func (a *App) idePortalPassword(_ http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
	u, s, err := a.portalUser(r)
	if err != nil {
		return nil, err
	}
	if u == nil {
		return redirectResponse("/portal/login", 303), nil
	}
	if a.ideSSOOn() {
		return a.redirect("/portal#ide-card", s, a.tr(r, ideSSOLine), ""), nil
	}
	f, err := a.usrFormOf(r, s)
	if err != nil {
		return nil, err
	}
	err = func() error {
		blocked, ip := a.throttled(r)
		if blocked {
			return IdeErr("身份验证过于频繁，请稍后再试")
		}
		if !checkPassword(f.Str("account_password"), pyStr(u["password_hash"])) {
			a.recordFail(ip)
			return IdeErr("用户面板登录密码不正确，请重新输入")
		}
		pw := f.Str("new")
		if pw != f.Str("new_confirm") {
			return IdeErr("两次输入的 IDE 密码不一致")
		}
		if job := a.ideOwnPasswordJob(); job != nil {
			// RC7: Root's protected own-password job; the authorizer
			// re-validates this request's portal session, CSRF and
			// account password on every callback.
			return job(r.Context(), usrInt(u["id"]), pyStr(u["username"]), pw, a.ownPasswordAuthorizer(r, f))
		}
		return a.ideSetOwnPassword(r.Context(), usrInt(u["id"]), pyStr(u["username"]), pw)
	}()
	if err != nil {
		if ideIsKind(err, "IdeError") {
			return a.redirect("/portal", s, "", a.emsgAny(r, err)), nil
		}
		return nil, err
	}
	return a.redirect("/portal", s, a.tr(r, "IDE 密码已设置，现在可以打开工作台了。"), ""), nil
}

// idePortalClaudePrepare mirrors portal_ide_claude_prepare. Its error
// messages are str(error), untranslated, exactly as web.py shows them.
func (a *App) idePortalClaudePrepare(_ http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
	u, s, err := a.portalUser(r)
	if err != nil {
		return nil, err
	}
	if u == nil {
		return redirectResponse("/portal/login", 303), nil
	}
	if _, err := a.form(r, s); err != nil {
		return nil, err
	}
	const back = "/portal#claude-ide-guide"
	ctx := r.Context()
	uid, username := usrInt(u["id"]), pyStr(u["username"])
	err = func() error {
		inst, err := a.usrGetIDE(ctx, uid)
		if err != nil {
			return err
		}
		if inst == nil {
			return IdeErr("请先开通自己的网页 IDE。")
		}
		if truthy(inst["temp"]) {
			return IdeErr("请先设置自己的 IDE 密码。")
		}
		ok, err := a.ideConfigureGateway(ctx, uid, username)
		if err != nil {
			return err
		}
		if !ok {
			return IdeErr("当前套餐分组不允许配置 Claude。")
		}
		if err := a.ideDeps().host.ScheduleExtensionInstall(ctx, uid, username); err != nil {
			if ideIsKind(err, "IdeError") {
				return err
			}
			return ideRuntimeError{err}
		}
		return nil
	}()
	if err != nil {
		var rt ideRuntimeError
		switch {
		case ideIsKind(err, "IdeError"):
			return a.redirect(back, s, "", err.Error()), nil
		case errors.As(err, &rt), ideIsKind(err, "ProvisionError"):
			// RuntimeError subclasses other than IdeError
			return a.redirect(back, s, "", "插件安装任务未启动，请联系管理员重试。"), nil
		}
		return nil, err
	}
	return a.redirect(back, s, a.tr(r, "已配置你自己的套餐网关，默认插件正在后台检查安装。稍后重载 IDE，按需启用 Claude。"), ""), nil
}

// ideRuntimeError marks schedule_install's RuntimeError.
type ideRuntimeError struct{ err error }

func (e ideRuntimeError) Error() string { return e.err.Error() }

// idePortalSSHKey mirrors portal_ssh_key.
func (a *App) idePortalSSHKey(_ http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
	u, s, err := a.portalUser(r)
	if err != nil {
		return nil, err
	}
	if u == nil {
		return redirectResponse("/portal/login", 303), nil
	}
	f, err := a.usrFormOf(r, s)
	if err != nil {
		return nil, err
	}
	if err := a.ideSubmitOwnPubkey(r.Context(), usrInt(u["id"]), f.Str("pubkey"), pyStr(u["username"])); err != nil {
		if usrIsUserErr(err) {
			return a.redirect("/portal", s, "", a.emsgAny(r, err)), nil
		}
		return nil, err
	}
	return a.redirect("/portal", s, a.tr(r, "SSH 公钥已提交并安装到服务器，现在可以用 SSH 连接了。"), ""), nil
}

// idePortalAIStatus mirrors portal_ide_ai_status.
func (a *App) idePortalAIStatus(_ http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
	headers := [][2]string{{"Cache-Control", "no-store, private"}, {"Vary", "Cookie"}}
	u, _, err := a.portalUser(r)
	if err != nil {
		return nil, err
	}
	if u == nil {
		return ideJSON(401, ideErrorBody("Sign in to your own account."), headers), nil
	}
	st := a.ideCodexStatus(r.Context(), usrInt(u["id"]), nil, false, false)
	return ideJSON(200, st.Public(a.lang(r)), headers), nil
}

// idePortalCodexPrepare mirrors portal_ide_codex_prepare.
func (a *App) idePortalCodexPrepare(_ http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
	u, s, err := a.portalUser(r)
	if err != nil {
		return nil, err
	}
	if u == nil {
		return redirectResponse("/portal/login", 303), nil
	}
	if expected := canonicalOrigin(a.Settings.BaseURL); expected == "" || r.Header.Get("Origin") != expected {
		return textResponse(403, "Request origin rejected"), nil
	}
	if _, err := a.form(r, s); err != nil {
		return nil, err
	}
	const back = "/portal#codex-ide-guide"
	ctx := r.Context()
	uid := usrInt(u["id"])
	own, err := a.usrGetIDE(ctx, uid)
	if err != nil {
		return nil, err
	}
	if own == nil || truthy(own["temp"]) {
		return a.redirect(back, s, "", a.tr(r, "请先设置自己的 IDE 密码。")), nil
	}
	st := a.ideCodexPrepare(ctx, uid, pyStr(u["username"]))
	msg := st.Public(a.lang(r)).Str("message")
	if st.Code == "configured" {
		return a.redirect(back, s, msg, ""), nil
	}
	return a.redirect(back, s, "", msg), nil
}
