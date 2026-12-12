// Package instanceweb is the Go port of the instance (Sharer-side) web
// service, platform/app/web.py, slice 1: the HTTP shell (routing,
// security headers, CSRF/form handling, itsdangerous-compatible session
// cookie), the language registry and template rendering, and the public /
// portal pages: landing (/), portal login (password + OAuth with the
// buy-offer carry), /portal home, /portal/billing and logout.
//
// Behaviour follows the live pilot node web.py (plan -> login -> purchase
// redirect, signed OAuth buy cookie, user tombstones), not the older
// repository copy. Routes not ported yet are answered by an optional
// Fallback handler (e.g. a reverse proxy to the Python service, which
// shares the same session cookie and database), or by the Python-style
// 404 handling when no fallback is configured.
package instanceweb

import (
	"context"
	"crypto/subtle"
	"errors"
	"log"
	"mime"
	"net"
	"net/http"
	"openwises/platform/internal/i18n"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"
)

// Owner admin session (1.0.13, same as the centre): 2 h idle, renewed on
// activity, 12 h after the sign-in at most (login_at). Variables so the
// Python-oracle goldens can replay the old 30-minute idle.
var (
	adminIdleSecs     int64 = 2 * 3600
	adminAbsoluteSecs int64 = 12 * 3600
)

const (
	sessionCookie = "apl_session"
	sessionAge    = 12 * 3600
	rememberAge   = 60 * 24 * 3600
	maxFormBytes  = 1 << 20
)

// App is one instance web service.
type App struct {
	// PortalDesktopOnly (Desktop-first): the portal shows only
	// the OpenWises Desktop way in; the browser IDE, VS Code / SSH setup and
	// API panels stay in the code, hidden (instance -portal-all-methods
	// shows them again). IDE provisioning itself goes on unchanged.
	PortalDesktopOnly bool
	// seatNet caches the seat network self-check (seat_netcheck.go).
	seatNet   seatNetState
	Settings  *Settings
	Store     *Store
	Trans     *Translator
	Pages     *Renderer
	Signer    *Signer
	UIVersion string
	StaticDir string

	Now   func() time.Time
	Token func(n int) string // secrets.token_urlsafe
	HTTP  *http.Client

	Gateway       Gateway
	Codex         CodexState
	IDE           IDE
	DesktopResume DesktopResume
	LookupHome    LookupHome
	// WorkspaceFiles runs the pinned ide-workspace-files-job for the
	// portal 「文件」 page (portal_files.go); nil = page off.
	WorkspaceFiles WorkspaceFilesRunner
	// Mail is mailer.send (nil: mail not configured / not wired).
	Mail MailSender
	// PayTransport carries payment-provider API calls (nil: default).
	PayTransport http.RoundTripper
	// Fallback serves routes this slice has not ported (nil: 404/405).
	Fallback http.Handler
	Logf     func(format string, args ...any)
	// PublicOffersPath is where the public seat-plan snapshot for the
	// instance agent is written (issue #8; "" = not written).
	PublicOffersPath string
	// PlatformCheckout is the seat checkout route (issue #39 phase B):
	// PlatformCheckoutAuto sends buyers to the centre checkout when the
	// agent reports it available; anything else (default "" = off for
	// embedders/tests, the command defaults to auto) keeps the
	// merchant checkout. PlatformOrdersDir is the agent hand-off
	// directory ("" = no platform orders).
	PlatformCheckout string
	// SeatRetention is the day-30 workspace deletion mode of expired
	// main-site seats (seat_expiry.go): on | dry-run | off; "" = on.
	SeatRetention     string
	PlatformOrdersDir string
	// ModproxyLimitsPath is the moderation proxy's per-AI-family limits
	// file (family_limits.go); "" = not written.
	ModproxyLimitsPath string

	mu          sync.Mutex
	fails       map[string][]float64
	jobWarnings []string // job_config_check.go
}

// Options for New.
type Options struct {
	Settings  *Settings
	UIVersion string
	StaticDir string
	Fallback  http.Handler
}

// New wires an App from settings: opens platform.db in place, loads the
// session secret (created 0600 if absent, as config.secret_file does),
// translations and templates.
func New(o Options) (*App, error) {
	st, err := OpenStore(o.Settings)
	if err != nil {
		return nil, err
	}
	secret, err := readSecretFile(o.Settings.SessionSecretPath(), 32)
	if err != nil {
		return nil, err
	}
	tr, err := sharedTranslator()
	if err != nil {
		return nil, err
	}
	pages, err := NewRenderer(tr, nil)
	if err != nil {
		return nil, err
	}
	a := &App{Settings: o.Settings, Store: st, Trans: tr, Pages: pages, Signer: NewSigner(secret, "session"),
		UIVersion: o.UIVersion, StaticDir: o.StaticDir, Fallback: o.Fallback,
		Now: time.Now, Token: tokenURLSafe, HTTP: &http.Client{Timeout: 20 * time.Second},
		Codex: unwiredCodex{}, LookupHome: osLookupHome, Logf: log.Printf}
	a.IDE = DBIDE{App: a}
	if newDefaultMailer != nil {
		a.Mail = newDefaultMailer(a)
	}
	for _, f := range appInits {
		f(a)
	}
	if err := a.RefreshFeatures(context.Background()); err != nil {
		return nil, err
	}
	return a, nil
}

// appInits lets area files wire their defaults into New (register from init()).
var appInits []func(a *App)

func (a *App) nowUnix() int64 { return a.Now().Unix() }

func (a *App) logf(format string, args ...any) {
	if a.Logf != nil {
		a.Logf(format, args...)
	}
}

// ---------- sessions ----------

func (a *App) session(r *http.Request) *OMap {
	c, err := r.Cookie(sessionCookie)
	if err != nil || c.Value == "" {
		return NewOMap()
	}
	v, err := a.Signer.Loads(c.Value, rememberAge, a.nowUnix())
	if err != nil {
		return NewOMap()
	}
	m, ok := v.(*OMap)
	if !ok {
		return NewOMap()
	}
	return m
}

func (a *App) setSession(resp *response, data *OMap) {
	age := sessionAge
	if truthy(data.Value("remember")) {
		age = rememberAge
	}
	val, err := a.Signer.Dumps(data, a.nowUnix())
	if err != nil {
		panic(err)
	}
	resp.setCookie(sessionCookie, val, cookieOpts{maxAge: intp(age), httpOnly: true, sameSite: "strict",
		secure: strings.HasPrefix(a.Settings.BaseURL, "https://")})
}

// redirect mirrors web._redirect.
func (a *App) redirect(url string, sess *OMap, flash, errMsg string) *response {
	resp := redirectResponse(url, 303)
	if sess != nil {
		sess = sess.Copy()
		if flash != "" {
			sess.Set("flash", flash)
		}
		if errMsg != "" {
			sess.Set("error", errMsg)
		}
		a.setSession(resp, sess)
	}
	return resp
}

func (a *App) lang(r *http.Request) string { return a.Trans.GetLang(r) }

// tr mirrors web.tr.
func (a *App) tr(r *http.Request, key string) string { return a.trp(r, key, nil) }

// acceptSiteLang is the browser's Accept-Language best match among the 8
// site languages when the visitor made no explicit choice (no ?lang=, no
// lang or ui_lang cookie) and it is not zh/en (1.0.35).
func (a *App) acceptSiteLang(r *http.Request) string {
	if r.URL.Query().Get("lang") != "" {
		return ""
	}
	if _, err := r.Cookie("lang"); err == nil {
		return ""
	}
	if _, err := r.Cookie("ui_lang"); err == nil {
		return ""
	}
	if l := i18n.NegotiateAccept(r.Header.Get("Accept-Language")); SiteLanguage(l) && l != "zh" && l != "en" {
		return l
	}
	return ""
}

// uiCookieLang is the extra site language (vi/fr/de/es/id/th) this browser
// picked over English pages, "" otherwise (1.0.16).
func (a *App) uiCookieLang(r *http.Request) string {
	if a.lang(r) != "en" {
		return ""
	}
	if c, err := r.Cookie("ui_lang"); err == nil && SiteLanguage(c.Value) && c.Value != "zh" && c.Value != "en" {
		return c.Value
	}
	// 1.0.35: the shared openwises.com lang cookie may name the language
	if c, err := r.Cookie("lang"); err == nil && SiteLanguage(c.Value) && c.Value != "zh" && c.Value != "en" {
		return c.Value
	}
	if l := a.acceptSiteLang(r); l != "" {
		return l
	}
	return ""
}

// trp is tr with {name} params; the extra site languages come from
// langdata/ui8.json through the English text (English when missing).
func (a *App) trp(r *http.Request, key string, params map[string]string) string {
	ul := a.uiCookieLang(r)
	if ul == "" {
		return a.Trans.Tr(a.lang(r), key, params)
	}
	msg := l8(ul, a.Trans.T(key, "en"), key)
	if len(params) == 0 {
		return msg
	}
	if out, ok := pyFormatNamed(msg, params); ok {
		return out
	}
	return msg
}

// emsg mirrors web._emsg for errors without I18n params.
func (a *App) emsg(r *http.Request, err error) string { return a.tr(r, err.Error()) }

// newSession builds the signed-in user session dict in Python's key order.
func (a *App) userSession(u map[string]any) *OMap {
	s := NewOMap()
	s.Set("role", "user")
	s.Set("uid", u["id"])
	s.Set("pw", last12(pyStr(u["password_hash"])))
	s.Set("csrf", a.Token(16))
	return s
}

func last12(s string) string {
	r := []rune(s)
	if len(r) > 12 {
		r = r[len(r)-12:]
	}
	return string(r)
}

// render mirrors web._render.
func (a *App) render(r *http.Request, page string, sess *OMap, ctx map[string]any) (*response, error) {
	flash, errMsg := sess.Pop("flash"), sess.Pop("error")
	c := r.Context()
	if _, ok := ctx["login_security"]; !ok {
		ctx["login_security"] = a.loginSecurityPublic(c)
	}
	if _, ok := ctx["user_passkey_enabled"]; !ok {
		ctx["user_passkey_enabled"] = a.passkeyEnabled(c)
	}
	lang := a.lang(r)
	if sess.Str("role") == "user" && truthy(sess.Value("uid")) {
		if _, ok := ctx["profile_meta"]; !ok {
			ctx["profile_meta"] = a.profileMeta(c, sess.Value("uid"))
		}
	}
	langs := make([]any, 0, len(a.Trans.Languages))
	for _, l := range a.Trans.Languages {
		name := l.Name
		if name == "" {
			name = l.Label
		}
		langs = append(langs, map[string]any{"code": l.Code, "label": l.Label, "name": name})
	}
	if _, ok := ctx["ow_center"]; !ok {
		ctx["ow_center"] = a.centerOrigin(c)
	}
	data := map[string]any{"sess": sess.Map(), "flash": flash, "error": errMsg, "csrf": sess.Str("csrf"),
		"settings": a.Settings.templateSettings(), "lang": lang, "languages": langs,
		"path": r.URL.Path, "ui_version": a.UIVersion, "ui_lang": a.uiLangFor(c, r, sess, lang),
		"STATUS": map[string]any{"invited": "待激活", "active": "正常", "expired": "已到期", "suspended": "已暂停", "deleting": "删除中"}}
	for k, v := range ctx {
		data[k] = v
	}
	body, err := a.Pages.Render(page, data)
	if err != nil {
		return nil, err
	}
	resp := htmlResponse(body)
	if truthy(flash) || truthy(errMsg) {
		a.setSession(resp, sess)
	}
	return resp, nil
}

// ---------- CSRF / form / throttling ----------

func (a *App) parseForm(r *http.Request) map[string][]string {
	r.Body = http.MaxBytesReader(nil, r.Body, maxFormBytes)
	ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	switch ct {
	case "multipart/form-data":
		if err := r.ParseMultipartForm(maxFormBytes); err == nil && r.MultipartForm != nil {
			return r.MultipartForm.Value
		}
	case "application/x-www-form-urlencoded":
		if err := r.ParseForm(); err == nil {
			return r.PostForm
		}
	}
	return map[string][]string{}
}

// formGet mirrors Starlette FormData.get: the last value of a repeated
// field wins.
func formGet(f map[string][]string, k string) (string, bool) {
	if v, ok := f[k]; ok && len(v) > 0 {
		return v[len(v)-1], true
	}
	return "", false
}

// form mirrors web._form: CSRF against the session, then Turnstile for
// protected paths. Failures are errPermission (403 text/plain).
func (a *App) form(r *http.Request, sess *OMap) (map[string][]string, error) {
	f := a.parseForm(r)
	got, _ := formGet(f, "csrf")
	want := sess.Str("csrf")
	if want == "" || subtle.ConstantTimeCompare([]byte(got), []byte(want)) != 1 {
		return nil, errPermission{"页面已过期，请刷新后重试"}
	}
	if loginProtected(r.URL.Path) {
		tok, _ := formGet(f, "cf-turnstile-response")
		if err := a.verifyTurnstile(r.Context(), tok); err != nil {
			return nil, err
		}
	}
	return f, nil
}

var trustedPeers = map[string]bool{"127.0.0.1": true, "::1": true, "172.17.0.1": true}

// clientIP mirrors web._client_ip.
func clientIP(r *http.Request) string {
	peer, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		peer = r.RemoteAddr
	}
	if peer == "" {
		peer = "?"
	}
	if trustedPeers[peer] {
		if fwd := strings.TrimSpace(r.Header.Get("X-Platform-Client-Ip")); fwd != "" {
			first := strings.TrimSpace(strings.Split(fwd, ",")[0])
			if rs := []rune(first); len(rs) > 64 {
				first = string(rs[:64])
			}
			if first != "" {
				return first
			}
			return peer
		}
	}
	return peer
}

// throttled mirrors web._throttled (10 failures per 10 minutes per IP,
// in memory like Python's module-level dict).
func (a *App) throttled(r *http.Request) (bool, string) {
	ip := clientIP(r)
	now := float64(a.Now().UnixNano()) / 1e9
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.fails == nil {
		a.fails = map[string][]float64{}
	}
	kept := a.fails[ip][:0]
	for _, t := range a.fails[ip] {
		if now-t < 600 {
			kept = append(kept, t)
		}
	}
	a.fails[ip] = kept
	return len(kept) >= 10, ip
}

func (a *App) recordFail(ip string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.fails == nil {
		a.fails = map[string][]float64{}
	}
	a.fails[ip] = append(a.fails[ip], float64(a.Now().UnixNano())/1e9)
}

// ---------- identities ----------

// admin mirrors web._admin (used here only to route "/" and /logout and
// for the idle-refresh middleware; the admin pages are another slice).
func (a *App) admin(r *http.Request) *OMap {
	s := a.session(r)
	if s.Str("role") != "admin" || !truthy(s.Value("admin_id")) {
		return nil
	}
	if seen, ok := toFloatIf(s.Value("seen")); ok && seen != 0 && float64(a.nowUnix())-seen > float64(adminIdleSecs) {
		return nil
	}
	if at, ok := toFloatIf(s.Value("login_at")); ok && at != 0 && float64(a.nowUnix())-at > float64(adminAbsoluteSecs) {
		return nil
	}
	c := r.Context()
	row, err := a.Store.Row(c, "SELECT * FROM admins WHERE id=?", s.Value("admin_id"))
	if err != nil || row == nil || pyStr(row["status"]) != "active" || !pyEq(row["username"], s.Value("admin_user")) {
		return nil
	}
	// co-admins are cancelled (owner 2026-11-13): their rows never admit
	if strings.HasPrefix(pyStr(row["password_hash"]), coAdminHashPrefix) {
		return nil
	}
	rev := int64(0)
	if rr, err := a.Store.Row(c, "SELECT revision FROM admin_recovery_accounts WHERE admin_id=?", row["id"]); err == nil && rr != nil {
		rev, _ = toInt64(rr["revision"])
	}
	have := s.Value("admin_rev")
	if have == nil {
		have = int64(0)
	}
	if !pyEq(have, rev) {
		return nil
	}
	return s
}

// portalUser mirrors web._portal_user (tombstoned "deleted" users are
// rejected like invited ones).
func (a *App) portalUser(r *http.Request) (map[string]any, *OMap, error) {
	s := a.session(r)
	if s.Str("role") != "user" {
		return nil, s, nil
	}
	u, err := a.Store.Row(r.Context(), "SELECT * FROM users WHERE id=?", s.Value("uid"))
	if err != nil {
		return nil, s, err
	}
	if u == nil || pyStr(u["status"]) == "invited" || pyStr(u["status"]) == "deleted" ||
		!pyEq(s.Value("pw"), last12(pyStr(u["password_hash"]))) {
		return nil, s, nil
	}
	return u, s, nil
}

// checkPassword mirrors users.check_password (bcrypt 4.2: inputs longer
// than 72 bytes are truncated, malformed hashes are a mismatch).
func checkPassword(pw, hashed string) bool {
	if hashed == "" {
		return false
	}
	b := []byte(pw)
	if len(b) > 72 {
		b = b[:72]
	}
	return bcrypt.CompareHashAndPassword([]byte(hashed), b) == nil
}

// ---------- serving ----------

type route struct {
	methods map[string]bool
	match   func(path string) (map[string]string, bool)
	handle  func(a *App, w http.ResponseWriter, r *http.Request, p map[string]string) (*response, error)
}

func exact(p string) func(string) (map[string]string, bool) {
	return func(path string) (map[string]string, bool) { return nil, path == p }
}

// pattern matches "/a/{x}/b" with single-segment parameters.
func pattern(p string) func(string) (map[string]string, bool) {
	want := strings.Split(p, "/")
	return func(path string) (map[string]string, bool) {
		got := strings.Split(path, "/")
		if len(got) != len(want) {
			return nil, false
		}
		params := map[string]string{}
		for i, w := range want {
			if strings.HasPrefix(w, "{") {
				if got[i] == "" {
					return nil, false
				}
				params[strings.Trim(w, "{}")] = got[i]
			} else if w != got[i] {
				return nil, false
			}
		}
		return params, true
	}
}

func methods(ms ...string) map[string]bool {
	m := map[string]bool{}
	for _, x := range ms {
		// FastAPI's @app.get registers GET only (HEAD gets 405), unlike
		// plain Starlette routes; only the /static mount answers HEAD.
		m[x] = true
	}
	return m
}

var routes = []route{
	{methods("GET"), exact("/"), (*App).handleIndex},
	{methods("GET"), exact("/login"), func(a *App, _ http.ResponseWriter, _ *http.Request, _ map[string]string) (*response, error) {
		return redirectResponse("/portal/login", 303), nil
	}},
	{methods("GET"), exact("/healthz"), func(a *App, _ http.ResponseWriter, _ *http.Request, _ map[string]string) (*response, error) {
		m := NewOMap()
		m.Set("ok", true)
		return healthzHeaders(jsonResponse(200, m)), nil
	}},
	// 1.0.15: the website's 购买前检测 and Desktop time /healthz from the
	// browser (CORS preflight, never cached).
	{methods("OPTIONS"), exact("/healthz"), func(a *App, _ http.ResponseWriter, _ *http.Request, _ map[string]string) (*response, error) {
		r := healthzHeaders(&response{status: 204, header: http.Header{}})
		r.header.Set("Access-Control-Allow-Methods", "GET, OPTIONS")
		r.header.Set("Access-Control-Max-Age", "600")
		return r, nil
	}},
	{methods("GET"), pattern("/lang/{code}"), (*App).handleLang},
	{methods("POST"), exact("/logout"), (*App).handleLogout},
	{methods("GET"), exact("/portal/login"), (*App).handlePortalLoginPage},
	{methods("POST"), exact("/portal/login"), (*App).handlePortalLogin},
	{methods("GET"), exact("/portal"), (*App).handlePortal},
	{methods("GET"), exact("/portal/billing"), (*App).handleBilling},
	{methods("GET"), exact("/portal/seat-caps"), (*App).handleSeatCaps},
	{methods("POST"), pattern("/portal/oauth/{provider}/start"), (*App).handleOAuthStart},
	{methods("GET"), pattern("/portal/oauth/{provider}/callback"), (*App).handleOAuthCallback},
}

var vendorRoots = []string{"/admin/dist", "/api/dist", "/admin/distribution", "/api/distribution",
	"/admin/publish", "/api/publish", "/admin/releases", "/api/releases",
	"/admin/settings/github", "/admin/settings/distribution",
	"/admin/software/publish", "/admin/software/releases"}

func vendorPath(p string) bool {
	for _, root := range vendorRoots {
		if p == root || strings.HasPrefix(p, root+"/") {
			return true
		}
	}
	return false
}

// ServeHTTP applies web.py's middleware stack (outermost first: security
// headers, vendor boundary, recovery Origin check) around routing.
func (a *App) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	defer func() {
		if v := recover(); v != nil {
			a.logf("instanceweb: panic %s %s: %v", r.Method, r.URL.Path, v)
			textResponse(500, "Internal Server Error").write(w, r.Method == http.MethodHead)
		}
	}()
	resp, handled := a.dispatch(w, r)
	if handled {
		return
	}
	if resp == nil {
		textResponse(500, "Internal Server Error").write(w, r.Method == http.MethodHead)
		return
	}
	if q := r.URL.Query().Get("lang"); q != "" && a.Trans.Known(q) && resp.header.Get("Set-Cookie") == "" {
		if c, err := r.Cookie("lang"); err != nil || c.Value != q {
			resp.setCookie("lang", q, cookieOpts{maxAge: intp(365 * 24 * 3600), path: "/", sameSite: "lax"})
		}
	}
	a.securityHeaders(r, resp)
	resp.write(w, r.Method == http.MethodHead)
}

func (a *App) securityHeaders(r *http.Request, resp *response) {
	for k, v := range map[string]string{"X-Content-Type-Options": "nosniff", "X-Frame-Options": "SAMEORIGIN",
		"Referrer-Policy": "same-origin", "Strict-Transport-Security": "max-age=31536000"} {
		if resp.header.Get(k) == "" {
			resp.header.Set(k, v)
		}
	}
	// Administrator idle timeout slides: refresh "seen" when the response
	// did not already set a cookie.
	s := a.session(r)
	if s.Str("role") == "admin" && truthy(s.Value("admin_id")) && truthy(s.Value("seen")) && len(resp.cookies) == 0 {
		s = s.Copy()
		s.Set("seen", a.nowUnix())
		a.setSession(resp, s)
	}
}

// dispatch returns (response, false) for buffered responses, or (nil,
// true) when the response was streamed (fallback proxy, static files).
func (a *App) dispatch(w http.ResponseWriter, r *http.Request) (*response, bool) {
	p := r.URL.Path
	// One account for the platform: node-local sign-in is retired
	// (node_signin.go).
	if resp := a.retiredSignIn(r); resp != nil {
		return resp, false
	}
	// A feature whose tables are absent goes to the fallback as a whole,
	// before any Go-side check (Python applies its own).
	if a.featureGate(w, r) {
		return nil, true
	}
	if r.Method == http.MethodPost && (p == "/portal/forgot" || strings.HasPrefix(p, "/portal/recovery/")) {
		expected := identityOrigin(a.Settings.BaseURL)
		if expected == "" || r.Header.Get("Origin") != expected {
			return textResponse(403, "Recovery request origin rejected"), false
		}
	}
	if vendorPath(p) && !a.Settings.EnableDistribute {
		return textResponse(403, "客户实例不提供厂商发布或分发功能。"), false
	}
	if strings.HasPrefix(p, "/static/") && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
		if a.serveStatic(w, r) {
			return nil, true
		}
		return a.notFound(r), false
	}
	pathMatched := false
	for _, rt := range routes {
		params, ok := rt.match(p)
		if !ok {
			continue
		}
		pathMatched = true
		if !rt.methods[r.Method] {
			continue
		}
		resp, err := rt.handle(a, w, r, params)
		var perm errPermission
		switch {
		case errors.As(err, &perm):
			return textResponse(403, a.tr(r, perm.msg)), false
		case err != nil:
			a.logf("instanceweb: %s %s: %v", r.Method, p, err)
			return nil, false
		case resp == nil:
			return nil, true // handler wrote the response itself
		}
		return resp, false
	}
	if a.Fallback != nil {
		a.Fallback.ServeHTTP(w, r)
		return nil, true
	}
	if pathMatched {
		resp := jsonResponse(405, map[string]any{"detail": "Method Not Allowed"})
		return resp, false
	}
	if p != "/" {
		alt := strings.TrimSuffix(p, "/")
		if !strings.HasSuffix(p, "/") {
			alt = p + "/"
		}
		for _, rt := range routes {
			if _, ok := rt.match(alt); ok {
				u := *r.URL
				u.Path = alt
				u.Scheme, u.Host = requestScheme(r), r.Host
				return redirectResponse(u.String(), 307), false
			}
		}
	}
	return a.notFound(r), false
}

func requestScheme(r *http.Request) string {
	peer, _, _ := net.SplitHostPort(r.RemoteAddr)
	if peer == "127.0.0.1" && r.Header.Get("X-Forwarded-Proto") != "" {
		return strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Proto"), ",")[0])
	}
	if r.TLS != nil {
		return "https"
	}
	return "http"
}

// notFound mirrors the StarletteHTTPException handler for 404.
func (a *App) notFound(r *http.Request) *response {
	if (r.Method == http.MethodGet || r.Method == http.MethodHead) && strings.Contains(r.Header.Get("Accept"), "text/html") {
		return redirectResponse("/", 303)
	}
	return jsonResponse(404, map[string]any{"detail": "Not Found"})
}

// serveStatic mirrors app.mount("/static", StaticFiles(...)).
func (a *App) serveStatic(w http.ResponseWriter, r *http.Request) bool {
	if a.StaticDir == "" {
		return false
	}
	rel := strings.TrimPrefix(r.URL.Path, "/static/")
	clean := filepath.Clean("/" + rel)
	if clean == "/" || strings.Contains(rel, "\x00") {
		return false
	}
	full := filepath.Join(a.StaticDir, clean)
	fi, err := os.Stat(full)
	if err != nil || !fi.Mode().IsRegular() {
		return false
	}
	f, err := os.Open(full)
	if err != nil {
		return false
	}
	defer f.Close()
	for k, v := range map[string]string{"X-Content-Type-Options": "nosniff", "X-Frame-Options": "SAMEORIGIN",
		"Referrer-Policy": "same-origin", "Strict-Transport-Security": "max-age=31536000"} {
		w.Header().Set(k, v)
	}
	http.ServeContent(w, r, fi.Name(), fi.ModTime(), f)
	return true
}

func identityOrigin(base string) string { return canonicalOrigin(base) }

// ClientIP exposes web._client_ip for the fallback proxy hop.
func ClientIP(r *http.Request) string { return clientIP(r) }

// sharedTranslator loads the embedded language data once; New() never
// mutates it.
var sharedTr struct {
	sync.Once
	t   *Translator
	err error
}

func sharedTranslator() (*Translator, error) {
	sharedTr.Do(func() { sharedTr.t, sharedTr.err = LoadTranslator() })
	return sharedTr.t, sharedTr.err
}

// healthzHeaders: readable from any page (no credentials), never cached.
func healthzHeaders(r *response) *response {
	if r.header == nil {
		r.header = http.Header{}
	}
	r.header.Set("Access-Control-Allow-Origin", "*")
	r.header.Set("Cache-Control", "no-store")
	return r
}

// uiLangFor is the exact site language for a page: a signed-in user's
// openwises.com language when the page speaks English (the zh/en page
// language is the user's choice too), else the page language.
func (a *App) uiLangFor(ctx context.Context, r *http.Request, sess *OMap, lang string) string {
	if lang != "en" {
		return lang
	}
	// a language picked on this node (/lang/<code>) wins, then the account's
	if c, err := r.Cookie("ui_lang"); err == nil && SiteLanguage(c.Value) && c.Value != "zh" {
		return c.Value
	}
	// then the shared lang cookie when it names another site language (1.0.33)
	if c, err := r.Cookie("lang"); err == nil && SiteLanguage(c.Value) && c.Value != "zh" && c.Value != "en" {
		return c.Value
	}
	if l := a.acceptSiteLang(r); l != "" {
		return l
	}
	if sess == nil || sess.Str("role") != "user" {
		return lang
	}
	uid, ok := toInt64(sess.Value("uid"))
	if !ok {
		return lang
	}
	if ul := a.UILang(ctx, uid); ul != "" && ul != "zh" {
		return ul
	}
	return lang
}
