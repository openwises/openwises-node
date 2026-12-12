package instanceweb

// portal_sso.go — main-site sign-in for seat buyers (owner 2026-11-12): a
// customer who bought a seat on this node on the main site uses
// 「用 OpenWises 账号登录」 on the portal login and lands in their cloud IDE.
//
//	POST /portal/sso/start  (the login form's second button, so 「记住我」
//	                        travels with it) sets a one-time state and
//	                        sends the browser to <centre>/account/nodes/
//	                        buyer-sso?instance_id=&host=&state=
//	GET  /portal/sso        the centre's assertion, one of
//	                        seat:    ?iid=&state=&seat=&exp=&n=&sig=, sig =
//	                                 HMAC-SHA256(node secret, "owbuyer1\n"+iid+
//	                                 "\n"+host+"\n"+state+"\n"+seat+"\n"+exp+
//	                                 "\n"+n): the seat's local user
//	                                 (market_seats);
//	                        account: ?iid=&state=&acct=&em=&exp=&n=&sig=, sig =
//	                                 HMAC-SHA256(node secret, "owbuyer2\n"+iid+
//	                                 "\n"+host+"\n"+state+"\n"+acct+"\n"+em+
//	                                 "\n"+exp+"\n"+n), for a main-site account
//	                                 without a seat here: the node user linked
//	                                 to acct, or the one whose email matches em
//	                                 (accountEmailHash of the verified address,
//	                                 "" when unverified), linked then
//	                                 (node_signin.go);
//	                        then: the pending IDE hop, else the user's own
//	                        IDE, else /portal.
//
// The start sends v=2: the centre answers a seat-less account with the
// account assertion only to nodes that understand it.

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"html"
	"net/http"
	"net/url"
	"openwises/platform/internal/modproxy"
	"strconv"
	"strings"
	"sync"
)

const (
	portalSSOStartPath = "/portal/sso/start"
	portalSSOPath      = "/portal/sso"
	buyerSSOCenterPath = "/account/nodes/buyer-sso"
	buyerProbeOK       = 3600
	buyerProbeRetry    = 600
)

func init() {
	registerRoutes(
		route{methods("POST"), exact(portalSSOStartPath), (*App).handlePortalSSOStart},
		route{methods("GET"), exact(portalSSOPath), (*App).handlePortalSSO},
	)
}

var buyerProbe struct {
	sync.Mutex
	center  string
	ok      bool
	at      int64
	running bool
}

// buyerSSOProbe reports whether the centre serves the buyer sign-in
// (replaceable in tests).
var buyerSSOProbe = func(a *App, center string) bool {
	c := &http.Client{Timeout: a.HTTP.Timeout, Transport: a.HTTP.Transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := c.Get(center + buyerSSOCenterPath)
	if err != nil {
		return false
	}
	resp.Body.Close()
	return resp.StatusCode != http.StatusNotFound && resp.StatusCode < 500
}

// buyerSSOReady reports whether the login page offers the buyer sign-in;
// a stale answer starts one background probe.
func (a *App) buyerSSOReady(ctx context.Context) bool {
	if !a.Store.DBExists() {
		return false
	}
	center, _, secret := a.nodeSSO(ctx)
	if secret == "" {
		return false
	}
	now := a.nowUnix()
	buyerProbe.Lock()
	defer buyerProbe.Unlock()
	if buyerProbe.center != center {
		buyerProbe.center, buyerProbe.ok, buyerProbe.at = center, false, 0
	}
	age := int64(buyerProbeRetry)
	if buyerProbe.ok {
		age = buyerProbeOK
	}
	if now-buyerProbe.at >= age && !buyerProbe.running {
		buyerProbe.running = true
		go func() {
			ok := buyerSSOProbe(a, center)
			buyerProbe.Lock()
			if buyerProbe.center == center {
				buyerProbe.ok, buyerProbe.at = ok, a.nowUnix()
			}
			buyerProbe.running = false
			buyerProbe.Unlock()
		}()
	}
	return buyerProbe.ok
}

// buyerAccountSig signs the account assertion (main-site account without a
// seat on this node).
func buyerAccountSig(secret, iid, host, state, acct, em string, exp int64, nonce string) string {
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte("owbuyer2\n" + iid + "\n" + host + "\n" + state + "\n" + acct + "\n" + em + "\n" + strconv.FormatInt(exp, 10) + "\n" + nonce))
	return hex.EncodeToString(m.Sum(nil))
}

func buyerSSOSig(secret, iid, host, state, seat string, exp int64, nonce string) string {
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte("owbuyer1\n" + iid + "\n" + host + "\n" + state + "\n" + seat + "\n" + strconv.FormatInt(exp, 10) + "\n" + nonce))
	return hex.EncodeToString(m.Sum(nil))
}

// POST /portal/sso/start
func (a *App) handlePortalSSOStart(_ http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
	sess := a.session(r)
	form, err := a.form(r, sess)
	if err != nil {
		return nil, err
	}
	v, _ := formGet(form, "remember")
	sess.Pop("invite_token")
	// co-admins are cancelled (node_admins.go): an older session's admin
	// intent is dropped, and the sign-in is always the user sign-in
	sess.Pop("admin_intent")
	sess.Pop("buyer_sso_silent") // the button is the normal sign-in
	return a.buyerSSORedirect(r, sess, v != "", "/portal/login")
}

// buyerSSORedirect sends the browser to the centre's buyer sign-in with a
// fresh state in sess (back to fail with a message when the node has no
// main-site settings yet).
func (a *App) buyerSSORedirect(r *http.Request, sess *OMap, remember bool, fail string) (*response, error) {
	center, instance, _ := a.nodeSSO(r.Context())
	if center == "" {
		return a.redirect(fail, sess, "", a.nodeText(r, "这个节点还没有连上 OpenWises 主站，暂时无法登录，请稍后再试。", "This node is not connected to OpenWises yet. Please try again later.")), nil
	}
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return nil, err
	}
	state := hex.EncodeToString(b[:])
	sess.Pop("buyer_sso_state") // pre-2026-11-14 single state
	sess.Pop("buyer_sso_exp")
	sess.Set("buyer_sso_states", buyerStatesAdd(sess.Str("buyer_sso_states"), state, a.nowUnix()))
	if remember {
		sess.Set("buyer_sso_remember", int64(1))
	} else {
		sess.Pop("buyer_sso_remember")
	}
	q := url.Values{"instance_id": {instance}, "host": {requestHost(r)}, "state": {state}, "v": {"2"}, "lang": {a.lang(r)}}
	if truthy(sess.Value("buyer_sso_silent")) {
		q.Set("mode", "silent")
	}
	resp := a.redirect(center+buyerSSOCenterPath+"?"+q.Encode(), sess, "", "")
	resp.header.Set("Cache-Control", "no-store")
	return resp, nil
}

// GET /portal/sso
func (a *App) handlePortalSSO(_ http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
	ctx := r.Context()
	q := r.URL.Query()
	ssoLang := ""
	// The session cookie is SameSite=Strict and browsers withhold it on the
	// redirect back from the centre when the chain started on openwises.com
	// (e.g. right after signing in there). Without it the state is never
	// found and the retry below bounced the browser between the centre and
	// this node for ever (ERR_TOO_MANY_REDIRECTS, 2026-11-14). Re-open the
	// same URL once from a page of this node: that navigation is same-site,
	// so the cookie is sent.
	_, ckErr := r.Cookie(sessionCookie)
	hasCookie := ckErr == nil
	if !hasCookie && q.Get("owb") != "1" && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
		q.Set("owb", "1")
		u := html.EscapeString(portalSSOPath + "?" + q.Encode())
		resp := htmlResponse(`<!doctype html><meta charset=utf-8><meta name=referrer content=no-referrer><meta http-equiv=refresh content="0;url=` + u + `"><title>OpenWises</title><p><a href="` + u + `">Continue</a></p>`)
		resp.header.Set("Cache-Control", "no-store")
		resp.header.Set("Referrer-Policy", "no-referrer")
		return resp, nil
	}
	sess := a.session(r)
	refuse := func(reason, msg string) (*response, error) {
		_ = a.audit(ctx, nil, "openwises", "user.login_sso_failed", requestHost(r), reason)
		// The silent entry check (node_entry.go) never shows the node's login
		// page: the visitor goes to the node's page on the main site.
		if truthy(sess.Value("buyer_sso_silent")) {
			sess.Pop("buyer_sso_silent")
			sess.Pop("buyer_sso_states")
			notice := "error"
			if strings.HasPrefix(reason, "no ") {
				notice = "noseat"
			}
			return a.nodeDetailRedirect(r, sess, notice), nil
		}
		// A lost or stale state (another tab, an old page, a slow sign-in) is
		// retried once with a fresh state instead of an error page.
		// Only with the session cookie present: without it the retry flag
		// cannot stick and the retry would loop.
		if hasCookie && (reason == "state" || reason == "expired or malformed") && !truthy(sess.Value("buyer_sso_retried")) {
			sess.Set("buyer_sso_retried", int64(1))
			return a.buyerSSORedirect(r, sess, truthy(sess.Value("buyer_sso_remember")), "/portal/login")
		}
		sess.Pop("buyer_sso_retried")
		sess.Pop("buyer_sso_states")
		resp := a.redirect("/portal/login", sess, "", msg)
		resp.header.Set("Referrer-Policy", "no-referrer")
		return resp, nil
	}
	fail := func(reason string) (*response, error) {
		return refuse(reason, a.nodeText(r, "登录链接已失效，请重新点击「用 OpenWises 账号登录」。", "The sign-in link has expired. Click 'Sign in with OpenWises' again."))
	}
	_, instance, secret := a.nodeSSO(ctx)
	if secret == "" {
		return fail("not enabled")
	}
	now := a.nowUnix()
	state := q.Get("state")
	rest, okState := buyerStatesTake(sess.Str("buyer_sso_states"), state, now)
	if !okState {
		return fail("state")
	}
	sess.Set("buyer_sso_states", rest)
	exp, err := strconv.ParseInt(q.Get("exp"), 10, 64)
	nonce, seat, acct, em := q.Get("n"), q.Get("seat"), q.Get("acct"), q.Get("em")
	byAccount := q.Has("acct")
	if err != nil || exp <= now || exp > now+adminSSOMaxAhead || q.Get("iid") != instance || !marketNonceRe.MatchString(nonce) ||
		(!byAccount && !platformRefRe.MatchString(seat)) ||
		(byAccount && (q.Has("seat") || !mainAccountRe.MatchString(acct) || (em != "" && !emailHashRe.MatchString(em)))) {
		return fail("expired or malformed")
	}
	want := buyerSSOSig(secret, instance, requestHost(r), state, seat, exp, nonce)
	if byAccount {
		want = buyerAccountSig(secret, instance, requestHost(r), state, acct, em, exp, nonce)
	}
	if !hmac.Equal([]byte(want), []byte(strings.ToLower(q.Get("sig")))) {
		return fail("signature")
	}
	if err := marketTables(ctx, a.Store.DB); err != nil {
		return nil, err
	}
	if _, err := a.Store.DB.ExecContext(ctx, "DELETE FROM market_nonces WHERE expires_at<?", now); err != nil {
		return nil, err
	}
	if _, err := a.Store.DB.ExecContext(ctx, "INSERT INTO market_nonces(nonce,expires_at) VALUES(?,?)", "buyer:"+nonce, exp); err != nil {
		return fail("replay")
	}
	sess.Pop("buyer_sso_retried")
	var u map[string]any
	how := "OpenWises account (main-site seat)"
	sess.Pop("admin_intent")
	invite := sess.Str("invite_token")
	sess.Pop("invite_token")
	flash := ""
	if byAccount && invite != "" {
		how = "OpenWises account (invite accepted)"
		var msg string
		u, msg, err = a.acceptInvite(r, invite, acct)
		if err == nil && u == nil {
			return refuse("invite", msg)
		}
		flash = msg
	} else if byAccount {
		how = "OpenWises account (linked)"
		u, err = a.linkedUser(ctx, secret, acct, strings.ToLower(em))
	} else {
		u, err = a.Store.Row(ctx, "SELECT u.* FROM market_seats s JOIN users u ON u.id=s.user_id WHERE s.seat_ref=? AND u.status NOT IN ('invited','deleted')", seat)
	}
	if err != nil {
		return nil, err
	}
	if u == nil && byAccount {
		return refuse("no node user for the account", a.nodeText(r, "你的 OpenWises 账号在这个节点还没有席位。请点「去 openwises.com 购买席位」在主站购买。",
			"Your OpenWises account has no seat on this node yet. Use 'Buy a seat on openwises.com' to buy one on the main site."))
	}
	if u == nil {
		return fail("no local user for the seat")
	}
	sess.Pop("buyer_sso_silent")
	// API grant from the platform admin: refreshed at every sign-in; no
	// (valid) api=1 on the assertion means no access.
	grant := "0"
	if q.Get("api") == "1" && hmac.Equal([]byte(modproxy.APIAccessSig(secret, instance, requestHost(r), state, nonce)), []byte(strings.ToLower(q.Get("asig")))) {
		grant = "1"
	}
	if uid, ok := toInt64(u["id"]); ok {
		if err := a.Store.KVSet(ctx, modproxy.APIAccessKey(uid), grant, now); err != nil {
			return nil, err
		}
		// Enterprise accounts (1.0.16, centre flag enterprise_methods): the
		// portal shows the browser IDE / VS Code ways again; refreshed at
		// every sign-in, a missing or bad signature turns it off.
		methods := ""
		if q.Get("methods") == "all" && hmac.Equal([]byte(ssoMethodsSig(secret, instance, requestHost(r), state, nonce)), []byte(strings.ToLower(q.Get("msig")))) {
			methods = "1"
		}
		if err := a.Store.KVSet(ctx, kvPortalAllMethods(uid), methods, now); err != nil {
			return nil, err
		}
		// Site language from the main site (signed); missing = unchanged.
		// 1.0.16: any of the 8 site languages. The node's own
		// pages still speak zh/en (users.lang); the exact code goes to
		// ui_lang:<uid> for the IDE and the pages already in 8 languages.
		if l := q.Get("lang"); SiteLanguage(l) &&
			hmac.Equal([]byte(ssoLangSig(secret, instance, requestHost(r), state, nonce, l)), []byte(strings.ToLower(q.Get("lsig")))) {
			page := "en"
			if l == "zh" {
				page = "zh"
			}
			if _, err := a.Store.DB.ExecContext(ctx, "UPDATE users SET lang=? WHERE id=?", page, uid); err != nil {
				return nil, err
			}
			u["lang"] = page
			if err := a.Store.KVSet(ctx, kvUILang(uid), l, now); err != nil {
				return nil, err
			}
			ssoLang = l
		}
	}
	if err := a.audit(ctx, nil, pyStr(u["username"]), "user.login", requestHost(r), how); err != nil {
		return nil, err
	}
	target := a.ideReturn(sess)
	if target == "" {
		target = a.ownIDEHop(ctx, u)
	}
	ns := a.userSession(u)
	if truthy(sess.Value("buyer_sso_remember")) {
		ns.Set("remember", int64(1))
	}
	if flash != "" {
		target = "/portal"
	}
	resp := a.redirect(target, ns, flash, "")
	if ssoLang != "" {
		// this browser keeps the language for flashes and signed-out pages
		a.setLangCookies(resp, ssoLang)
	}
	resp.header.Set("Referrer-Policy", "no-referrer")
	resp.header.Set("Cache-Control", "no-store")
	return resp, nil
}

// ownIDEHop is where a portal sign-in lands (the IDE hop is retired).
func (a *App) ownIDEHop(_ context.Context, _ map[string]any) string { return "/portal" }

// Buyer sign-in states (owner 2026-11-14): every start keeps its own state
// for buyerSSOStateTTL, so several starts (tabs, double clicks) do not
// invalidate each other. Stored in the session as "state:exp,..." (newest
// last, at most buyerSSOStatesMax).
const (
	buyerSSOStateTTL  = 1800
	buyerSSOStatesMax = 5
)

func buyerStatesParse(v string, now int64) [][2]string {
	var out [][2]string
	for _, item := range strings.Split(v, ",") {
		st, ex, ok := strings.Cut(item, ":")
		e, err := strconv.ParseInt(ex, 10, 64)
		if !ok || err != nil || e < now || len(st) != 32 {
			continue
		}
		out = append(out, [2]string{st, ex})
	}
	return out
}

func buyerStatesJoin(l [][2]string) string {
	parts := make([]string, 0, len(l))
	for _, x := range l {
		parts = append(parts, x[0]+":"+x[1])
	}
	return strings.Join(parts, ",")
}

func buyerStatesAdd(v, state string, now int64) string {
	l := append(buyerStatesParse(v, now), [2]string{state, strconv.FormatInt(now+buyerSSOStateTTL, 10)})
	if len(l) > buyerSSOStatesMax {
		l = l[len(l)-buyerSSOStatesMax:]
	}
	return buyerStatesJoin(l)
}

// buyerStatesTake removes state from v when it is live and reports it.
func buyerStatesTake(v, state string, now int64) (string, bool) {
	l := buyerStatesParse(v, now)
	for i, x := range l {
		if state != "" && hmac.Equal([]byte(x[0]), []byte(state)) {
			return buyerStatesJoin(append(l[:i:i], l[i+1:]...)), true
		}
	}
	return buyerStatesJoin(l), false
}

// ssoLangSig signs the site language on the centre's sign-in assertion
// (nodeconfig.LangSig on the centre).
func ssoLangSig(secret, iid, host, state, nonce, lang string) string {
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte("owlang1\n" + iid + "\n" + host + "\n" + state + "\n" + nonce + "\n" + lang))
	return hex.EncodeToString(m.Sum(nil))
}

// ssoMethodsSig signs the enterprise switch on the buyer assertion.
func ssoMethodsSig(secret, iid, host, state, nonce string) string {
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte("owmethods1\n" + iid + "\n" + host + "\n" + state + "\n" + nonce + "\nall"))
	return hex.EncodeToString(m.Sum(nil))
}

func kvPortalAllMethods(uid int64) string { return "portal_all_methods:" + strconv.FormatInt(uid, 10) }

// SiteLanguages are the languages every OpenWises surface supports, in menu
// order (i18n/languages.json, visible ones; English is the fallback).
var SiteLanguages = []string{"en", "zh", "vi", "fr", "de", "es", "id", "th"}

// SiteLanguage reports whether code is one of SiteLanguages.
func SiteLanguage(code string) bool {
	for _, c := range SiteLanguages {
		if c == code {
			return true
		}
	}
	return false
}

func kvUILang(uid int64) string { return "ui_lang:" + strconv.FormatInt(uid, 10) }

// UILang is the user's exact site language ("" = unknown).
func (a *App) UILang(ctx context.Context, uid int64) string {
	v, ok, _ := a.Store.KVGet(ctx, kvUILang(uid))
	if ok && SiteLanguage(v) {
		return v
	}
	return ""
}
