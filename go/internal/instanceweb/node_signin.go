package instanceweb

// node_signin.go — one account for the whole platform (owner 2026-11-12):
// every sign-in is verified on openwises.com. The node keeps no web
// password form, for buyers and for its owner alike:
//
//   - buyers: 「用 OpenWises 账号登录」 (portal_sso.go), the only action on
//     GET / and /portal/login;
//   - the node owner: the main site's owner sign-in (admin_sso.go), the only
//     action on /admin/login.
//
// The node-local password, Google/GitHub, registration, initial admin
// password and own-password entry points are retired here, before routing:
// their pages send the browser on, their form posts are refused. Invites are
// accepted with 「用 OpenWises 账号登录」 (node_invite.go). There is no
// break-glass; a node that cannot reach the main site is redeployed by its
// owner.
//
// Main-site accounts are linked to node users (market_accounts): a seat
// bought on the main site is linked by its seat; an existing node user is
// linked on the first main-site sign-in whose verified email matches the
// user's email, or by the node admin (POST /admin/openwises-account).

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"regexp"
	"strings"
)

const marketAccountsSchema = `CREATE TABLE IF NOT EXISTS market_accounts(account_id TEXT PRIMARY KEY,user_id INTEGER NOT NULL UNIQUE,
how TEXT NOT NULL,linked_at INTEGER NOT NULL)`

var (
	mainAccountRe = regexp.MustCompile(`^[0-9a-f]{32}$`)
	emailHashRe   = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

func init() {
	registerRoutes(route{methods("POST"), exact("/admin/openwises-account"), (*App).handleAdminLinkAccount})
}

// retiredSignInRoute reports how a request to a retired node-local
// sign-in entry point is answered: "" (route normally), "portal" or
// "admin" (303 to that sign-in page; a POST also gets the message),
// "admin-home" (the admin's own password page: 303 to /admin) or
// "register" (303 to the main-site registration). The password reset,
// recovery and passkey pages were removed with the account-security
// change (account_center.go).
func retiredSignInRoute(method, p string) string {
	switch method {
	case http.MethodGet, http.MethodHead:
		switch {
		case p == "/admin/init-password":
			return "admin"
		case p == "/admin/password":
			return "admin-home"
		case p == "/portal/register":
			return "register"
		}
	case http.MethodPost:
		switch {
		case p == "/admin/login" || p == "/admin/init-password":
			return "admin"
		case p == "/admin/password":
			return "admin-home"
		case p == "/portal/login" || p == "/portal/register" || (strings.HasPrefix(p, "/portal/oauth/") && strings.HasSuffix(p, "/start")):
			return "portal"
		}
	}
	return ""
}

// retiredSignIn answers the retired node-local sign-in entry points (nil:
// route normally).
func (a *App) retiredSignIn(r *http.Request) *response {
	kind := retiredSignInRoute(r.Method, r.URL.Path)
	if kind == "" {
		return nil
	}
	post := r.Method == http.MethodPost
	msg := a.nodeText(r, "请用 OpenWises 账号登录。", "Sign in with your OpenWises account.")
	switch kind {
	case "register":
		return redirectResponse(a.centerOrigin(r.Context())+"/account/register", 303)
	case "admin-home":
		if post {
			return a.redirect("/admin", a.session(r), "", a.nodeText(r, "节点不再使用密码；账号安全在 openwises.com 管理。", "Nodes no longer use passwords; manage account security on openwises.com."))
		}
		return redirectResponse("/admin", 303)
	}
	target := "/" + kind + "/login"
	if post {
		return a.redirect(target, a.session(r), "", msg)
	}
	return redirectResponse(target, 303)
}

// nodeText picks the Chinese or English literal for the request language
// (brand names stay as written: the button says 「用 OpenWises 账号登录」).
func (a *App) nodeText(r *http.Request, zh, en string) string {
	if ul := a.uiCookieLang(r); ul != "" {
		return l8(ul, en, zh) // 1.0.17: the six other site languages
	}
	if a.lang(r) == "en" {
		return en
	}
	return zh
}

// accountEmailHash is the main site's email proof for a node: the node
// compares hashes, the address itself is never sent.
func accountEmailHash(secret, email string) string {
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte("owemail1\n" + strings.ToLower(strings.TrimSpace(email))))
	return hex.EncodeToString(m.Sum(nil))
}

// linkedUser returns the node user linked to a main-site account, linking
// an unlinked user whose email matches emailHash (the centre sends it only
// for a verified address). nil: no user for this account on this node.
func (a *App) linkedUser(ctx context.Context, secret, account, emailHash string) (map[string]any, error) {
	if _, err := a.Store.DB.ExecContext(ctx, marketAccountsSchema); err != nil {
		return nil, err
	}
	u, err := a.Store.Row(ctx, "SELECT u.* FROM market_accounts m JOIN users u ON u.id=m.user_id WHERE m.account_id=? AND u.status NOT IN ('invited','deleted')", account)
	if err != nil || u != nil || emailHash == "" {
		return u, err
	}
	rows, err := a.Store.Rows(ctx, `SELECT u.id, u.email, r.email AS recovery_email, r.verified_at FROM users u
LEFT JOIN user_recovery_accounts r ON r.user_id=u.id
WHERE u.status NOT IN ('invited','deleted') AND u.id NOT IN (SELECT user_id FROM market_accounts)`)
	if err != nil {
		// no recovery table on this node: match the users' own emails
		rows, err = a.Store.Rows(ctx, "SELECT id, email FROM users WHERE status NOT IN ('invited','deleted') AND id NOT IN (SELECT user_id FROM market_accounts)")
		if err != nil {
			return nil, err
		}
	}
	var match any
	n := 0
	for _, row := range rows {
		hit := false
		if e := pyStr(row["email"]); e != "" && hmac.Equal([]byte(accountEmailHash(secret, e)), []byte(emailHash)) {
			hit = true
		}
		if e := pyStr(row["recovery_email"]); e != "" && truthy(row["verified_at"]) && hmac.Equal([]byte(accountEmailHash(secret, e)), []byte(emailHash)) {
			hit = true
		}
		if hit {
			match = row["id"]
			n++
		}
	}
	if n != 1 {
		return nil, nil
	}
	if _, err := a.Store.DB.ExecContext(ctx, "INSERT INTO market_accounts(account_id,user_id,how,linked_at) VALUES(?,?,?,?)", account, match, "email", a.nowUnix()); err != nil {
		return nil, err
	}
	u, err = a.Store.Row(ctx, "SELECT * FROM users WHERE id=?", match)
	if err != nil || u == nil {
		return u, err
	}
	if err := a.audit(ctx, nil, pyStr(u["username"]), "user.link_openwises", account, "verified email"); err != nil {
		return nil, err
	}
	return u, nil
}

// POST /admin/openwises-account  uid=&account=  links a node user to a
// main-site account: a verified email (resolved by the centre) or the
// account id; empty: unlink. account_id= is accepted as well.
func (a *App) handleAdminLinkAccount(_ http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
	c := r.Context()
	s, resp := a.needAdmin(r)
	if resp != nil {
		return resp, nil
	}
	form, err := a.admForm(r, s)
	if err != nil {
		return nil, err
	}
	uid, bad := admPathInt(form.str("uid"), "uid")
	if bad != nil {
		return bad, nil
	}
	back := "/admin/users/" + form.str("uid")
	u, err := a.Store.Row(c, "SELECT * FROM users WHERE id=?", uid)
	if err != nil {
		return nil, err
	}
	if u == nil {
		return a.redirect("/admin", s, "", a.nodeText(r, "用户不存在", "User not found")), nil
	}
	in := form.str("account")
	if _, ok := form["account"]; !ok {
		in = form.str("account_id")
	}
	acct := ""
	if strings.TrimSpace(in) != "" {
		var msg string
		if acct, msg, err = a.resolveAccount(r, in); err != nil {
			return nil, err
		} else if msg != "" {
			return a.redirect(back, s, "", msg), nil
		}
	}
	if _, err := a.Store.DB.ExecContext(c, marketAccountsSchema); err != nil {
		return nil, err
	}
	if _, err := a.Store.DB.ExecContext(c, "DELETE FROM market_accounts WHERE user_id=? OR account_id=?", uid, acct); err != nil {
		return nil, err
	}
	actor := pyStr(s.Value("admin_user"))
	if acct == "" {
		if err := a.audit(c, nil, actor, "user.unlink_openwises", pyStr(u["username"]), ""); err != nil {
			return nil, err
		}
		return a.redirect(back, s, a.nodeText(r, "已解除 OpenWises 账号关联", "OpenWises account unlinked"), ""), nil
	}
	if _, err := a.Store.DB.ExecContext(c, "INSERT INTO market_accounts(account_id,user_id,how,linked_at) VALUES(?,?,?,?)", acct, uid, "admin", a.nowUnix()); err != nil {
		return nil, err
	}
	if err := a.audit(c, nil, actor, "user.link_openwises", pyStr(u["username"]), acct); err != nil {
		return nil, err
	}
	return a.redirect(back, s, a.nodeText(r, "已关联 OpenWises 账号", "OpenWises account linked"), ""), nil
}
