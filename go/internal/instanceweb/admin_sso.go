package instanceweb

// admin_sso.go — central marketplace phase 2: the node owner signs in to
// this node's admin with their main-site (OpenWises) account.
//
//	GET /admin/sso/start  sets a one-time state in the session and sends
//	                      the browser to <centre>/account/nodes/admin-sso
//	                      ?instance_id=&host=&state= (the centre checks
//	                      that the signed-in customer is this node's
//	                      bound owner)
//	GET /admin/sso        the centre's signed assertion:
//	                      ?iid=&state=&exp=&n=&sig=, sig =
//	                      HMAC-SHA256(secret, "owsso1\n"+iid+"\n"+host+
//	                      "\n"+state+"\n"+exp+"\n"+n); valid only for this
//	                      instance, this hostname, this browser's state,
//	                      at most 180 s ahead, each n once
//
// The secret comes with the node settings document (node_config.go). The
// owner gets an admin session as the node's owner account (one admins row
// marked by an unusable password hash, created on first use). Since
// 2026-11-12 this is the only admin sign-in: the local admin password form
// is retired (node_signin.go).

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

const (
	adminSSOStartPath = "/admin/sso/start"
	adminSSOPath      = "/admin/sso"
	// adminSSOHash marks the owner's admins row: no password verifies
	// against it.
	adminSSOHash      = "!sso"
	adminSSOUser      = "openwises-owner"
	adminSSOStateTTL  = 600
	adminSSOMaxAhead  = 180
	adminSSOCenterURL = "/account/nodes/admin-sso"
)

func init() {
	registerRoutes(
		route{methods("GET"), exact(adminSSOStartPath), (*App).handleAdminSSOStart},
		route{methods("GET"), exact(adminSSOPath), (*App).handleAdminSSO},
	)
}

// nodeSSO returns the centre origin, instance id and secret ("" when the
// main site has not sent them).
func (a *App) nodeSSO(ctx context.Context) (center, instance, secret string) {
	get := func(k string) string {
		v, ok, err := a.Store.KVGet(ctx, k)
		if err != nil || !ok {
			return ""
		}
		return v
	}
	center, instance, secret = get(kvNodeSSOCenter), get(kvNodeSSOInstance), get(kvNodeSSOSecret)
	if center == "" || instance == "" || !nodeSecretRe.MatchString(secret) {
		return "", "", ""
	}
	return center, instance, secret
}

// accountCenterDefault is the main site when the node has no centre
// origin yet (one OpenWises account for the whole platform, owner
// 2026-11-12).
const accountCenterDefault = "https://openwises.com"

// accountCenterURL is the main-site page path on this node's centre:
// password, recovery email and passkeys live in the OpenWises account
// (customer account security is /account/profile; reset is
// /account/forgot), never on the node.
func (a *App) accountCenterURL(ctx context.Context, path string) string {
	center := accountCenterDefault
	if a.Store.DBExists() {
		if c, _, _ := a.nodeSSO(ctx); c != "" {
			center = c
		}
	}
	return strings.TrimRight(center, "/") + path
}

// nodeSSOReady reports whether the login page offers 「用 OpenWises 账号登录」.
func (a *App) nodeSSOReady(ctx context.Context) bool {
	if !a.Store.DBExists() {
		return false
	}
	_, _, secret := a.nodeSSO(ctx)
	return secret != ""
}

// ssoLoginLabel is the sign-in button text, a literal per language: the
// Chinese label is exactly 「用 OpenWises 账号登录」 (owner 2026-11-12), so it
// never goes through the brand rewrite of t / tr.
func (a *App) ssoLoginLabel(r *http.Request) string {
	return a.nodeText(r, "用 OpenWises 账号登录", "Sign in with OpenWises")
}

func adminSSOSig(secret, iid, host, state string, exp int64, nonce string) string {
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte("owsso1\n" + iid + "\n" + host + "\n" + state + "\n" + strconv.FormatInt(exp, 10) + "\n" + nonce))
	return hex.EncodeToString(m.Sum(nil))
}

func requestHost(r *http.Request) string {
	h := strings.ToLower(strings.TrimSpace(r.Host))
	if i := strings.LastIndexByte(h, ':'); i >= 0 && !strings.Contains(h[i:], "]") {
		h = h[:i]
	}
	return h
}

// GET /admin/sso/start
func (a *App) handleAdminSSOStart(_ http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
	ctx := r.Context()
	sess := a.session(r)
	center, instance, _ := a.nodeSSO(ctx)
	if center == "" {
		return a.redirect("/admin/login", sess, "", a.nodeText(r, "这个节点还没有连上 OpenWises 主站，暂时无法登录。请在主站「我的节点」检查节点状态。", "This node is not connected to OpenWises yet, so sign-in is not available. Check the node under My nodes on openwises.com.")), nil
	}
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return nil, err
	}
	state := hex.EncodeToString(b[:])
	sess.Set("sso_state", state)
	sess.Set("sso_state_exp", a.nowUnix()+adminSSOStateTTL)
	// 1.0.16 (Desktop 「打开节点管理」 via openwises.com): where to land after
	// the sign-in, an admin page of this node only.
	if next := adminSSONext(r.URL.Query().Get("next")); next != "" {
		sess.Set("sso_next", next)
	} else {
		sess.Pop("sso_next")
	}
	q := url.Values{"instance_id": {instance}, "host": {requestHost(r)}, "state": {state}}
	resp := a.redirect(center+adminSSOCenterURL+"?"+q.Encode(), sess, "", "")
	resp.header.Set("Cache-Control", "no-store")
	// The centre's link carries its language (?lang=zh); keep it for the node
	// admin the sign-in lands on (the generic ?lang cookie is skipped on a
	// response that already sets the session cookie).
	if l := r.URL.Query().Get("lang"); l != "" && (a.Trans.Known(l) || SiteLanguage(l)) {
		a.setLangCookies(resp, l)
	}
	return resp, nil
}

// ensureSSOAdmin returns the owner's admins row (creating or re-enabling
// it).
func (a *App) ensureSSOAdmin(ctx context.Context) (map[string]any, error) {
	row, err := a.Store.Row(ctx, "SELECT * FROM admins WHERE password_hash=? ORDER BY id LIMIT 1", adminSSOHash)
	if err != nil {
		return nil, err
	}
	now := a.nowUnix()
	if row == nil {
		name := adminSSOUser
		for i := 2; ; i++ {
			taken, err := a.admGetByUsername(ctx, name)
			if err != nil {
				return nil, err
			}
			if taken == nil {
				break
			}
			name = adminSSOUser + "-" + strconv.Itoa(i)
		}
		if _, err := a.Store.DB.ExecContext(ctx, "INSERT INTO admins (username, password_hash, status, must_change, created_at, updated_at) VALUES (?, ?, 'active', 0, ?, ?)",
			name, adminSSOHash, now, now); err != nil {
			return nil, err
		}
		return a.admGetByUsername(ctx, name)
	}
	if _, err := a.Store.DB.ExecContext(ctx, "UPDATE admins SET status='active', must_change=0, failed_attempts=0, locked_until=NULL, last_login_at=?, updated_at=? WHERE id=?",
		now, now, row["id"]); err != nil {
		return nil, err
	}
	return a.admGetAdmin(ctx, row["id"])
}

// GET /admin/sso
func (a *App) handleAdminSSO(_ http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
	ctx := r.Context()
	sess := a.session(r)
	q := r.URL.Query()
	fail := func(reason string) (*response, error) {
		_ = a.audit(ctx, nil, "openwises", "admin.login_sso_failed", requestHost(r), reason)
		sess.Pop("sso_state")
		sess.Pop("sso_state_exp")
		resp := a.redirect("/admin/login", sess, "", a.tr(r, "登录链接已失效，请重新点击「用 OpenWises 账号登录」。"))
		resp.header.Set("Referrer-Policy", "no-referrer")
		return resp, nil
	}
	_, instance, secret := a.nodeSSO(ctx)
	if secret == "" {
		return fail("not enabled")
	}
	now := a.nowUnix()
	state := q.Get("state")
	stateExp, _ := toInt64(sess.Value("sso_state_exp"))
	if want := sess.Str("sso_state"); want == "" || !hmac.Equal([]byte(want), []byte(state)) || stateExp < now {
		return fail("state")
	}
	exp, err := strconv.ParseInt(q.Get("exp"), 10, 64)
	nonce := q.Get("n")
	if err != nil || exp <= now || exp > now+adminSSOMaxAhead || q.Get("iid") != instance || !marketNonceRe.MatchString(nonce) {
		return fail("expired or malformed")
	}
	want := adminSSOSig(secret, instance, requestHost(r), state, exp, nonce)
	if !hmac.Equal([]byte(want), []byte(strings.ToLower(q.Get("sig")))) {
		return fail("signature")
	}
	if err := marketTables(ctx, a.Store.DB); err != nil {
		return nil, err
	}
	if _, err := a.Store.DB.ExecContext(ctx, "DELETE FROM market_nonces WHERE expires_at<?", now); err != nil {
		return nil, err
	}
	if _, err := a.Store.DB.ExecContext(ctx, "INSERT INTO market_nonces(nonce,expires_at) VALUES(?,?)", "sso:"+nonce, exp); err != nil {
		return fail("replay")
	}
	row, err := a.ensureSSOAdmin(ctx)
	if err != nil || row == nil {
		if err == nil {
			err = errNodeConfig
		}
		return nil, err
	}
	if err := a.audit(ctx, nil, pyStr(row["username"]), "admin.login", requestHost(r), "OpenWises account (node owner)"); err != nil {
		return nil, err
	}
	ns := NewOMap()
	ns.Set("role", "admin")
	ns.Set("admin_id", row["id"])
	ns.Set("admin_user", row["username"])
	ns.Set("csrf", a.Token(16))
	ns.Set("iat", now)
	ns.Set("seen", now)
	ns.Set("login_at", now)
	rev, err := a.admRevision(ctx, row["id"])
	if err != nil {
		return nil, err
	}
	ns.Set("admin_rev", rev)
	landing := "/admin"
	if next := adminSSONext(sess.Str("sso_next")); next != "" {
		landing = next
	}
	resp := a.redirect(landing, ns, "", "")
	// The centre passes the signed-in user's language (?lang=zh|en) on every
	// sign-in, so the node admin follows the centre; without it the browser's
	// Accept-Language applies, and a switch made on the node stays.
	if l := q.Get("lang"); l != "" && (a.Trans.Known(l) || SiteLanguage(l)) {
		a.setLangCookies(resp, l)
	}
	resp.header.Set("Referrer-Policy", "no-referrer")
	resp.header.Set("Cache-Control", "no-store")
	return resp, nil
}

// adminSSONext returns next when it is a plain path on this node's admin
// ("/admin" or "/admin/…", no scheme, host, "//", "\\" or dot segments), else "".
func adminSSONext(next string) string {
	if len(next) > 200 || !(next == "/admin" || strings.HasPrefix(next, "/admin/")) ||
		strings.Contains(next, "//") || strings.Contains(next, "\\") || strings.Contains(next, "/../") || strings.HasSuffix(next, "/..") ||
		strings.ContainsAny(next, "\r\n\t#") {
		return ""
	}
	u, err := url.Parse(next)
	if err != nil || u.Scheme != "" || u.Host != "" || u.User != nil {
		return ""
	}
	return next
}

// setLangCookies stores a site language: zh/en as the page language, the
// other six as ui_lang over English pages (1.0.16).
func (a *App) setLangCookies(resp *response, l string) {
	year := intp(365 * 24 * 3600)
	if a.Trans.Known(l) {
		resp.setCookie("lang", l, cookieOpts{maxAge: year, path: "/", sameSite: "lax"})
		resp.setCookie("ui_lang", "", cookieOpts{maxAge: intp(0), path: "/", sameSite: "lax"})
		return
	}
	resp.setCookie("lang", "en", cookieOpts{maxAge: year, path: "/", sameSite: "lax"})
	resp.setCookie("ui_lang", l, cookieOpts{maxAge: year, path: "/", sameSite: "lax"})
}
