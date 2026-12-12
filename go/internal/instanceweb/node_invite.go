package instanceweb

// node_invite.go — invites without node passwords (owner 2026-11-12): the
// invite page offers 「用 OpenWises 账号登录」; after the main-site sign-in
// the invited user is activated (key created as before, shown once on
// /portal) and bound to that main-site account (market_accounts, how
// "invite"). The node password usrActivate still stores is random and
// never shown; no node page accepts a password.

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/http"
)

// POST /invite/{token}: start the main-site sign-in for this invite.
func (a *App) usrInviteActivate(_ http.ResponseWriter, r *http.Request, p map[string]string) (*response, error) {
	token := p["token"]
	sess := a.session(r)
	form, err := a.usrFormOf(r, sess)
	if err != nil {
		return nil, err
	}
	u, err := a.usrInviteUser(r.Context(), token)
	if err != nil {
		return nil, err
	}
	if u == nil {
		return a.redirect("/invite/"+token, sess, "", a.tr(r, "邀请链接无效、已使用或已过期，请联系管理员重新发送")), nil
	}
	remember, _ := form.Get("remember")
	sess.Set("invite_token", token)
	sess.Pop("buyer_sso_silent")
	return a.buyerSSORedirect(r, sess, remember != "", "/invite/"+token)
}

// acceptInvite activates the invited user and binds it to the main-site
// account. A nil user comes with the refusal message; otherwise msg is the
// flash for /portal.
func (a *App) acceptInvite(r *http.Request, token, account string) (map[string]any, string, error) {
	ctx := r.Context()
	if _, err := a.Store.DB.ExecContext(ctx, marketAccountsSchema); err != nil {
		return nil, "", err
	}
	if row, err := a.Store.Row(ctx, "SELECT user_id FROM market_accounts WHERE account_id=?", account); err != nil {
		return nil, "", err
	} else if row != nil {
		return nil, a.nodeText(r, "这个 OpenWises 账号已经关联本节点的另一个用户。请换一个账号接受邀请，或联系节点管理员。",
			"This OpenWises account is already linked to another user on this node. Accept the invite with another account, or contact the node admin."), nil
	}
	var b [24]byte
	if _, err := rand.Read(b[:]); err != nil {
		return nil, "", err
	}
	uid, err := a.usrActivate(ctx, token, "Ow1-"+hex.EncodeToString(b[:]), a.lang(r))
	if err != nil {
		var ie *I18nError
		if errors.As(err, &ie) && (ie.Kind == "UserError" || ie.Kind == "GatewayError") || errors.Is(err, ErrGatewayUnavailable) {
			return nil, a.trf(r, "激活失败：{e}", "e", a.emsgAny(r, err)), nil
		}
		return nil, "", err
	}
	if _, err := a.Store.DB.ExecContext(ctx, "INSERT INTO market_accounts(account_id,user_id,how,linked_at) VALUES(?,?,?,?)", account, uid, "invite", a.nowUnix()); err != nil {
		return nil, "", err
	}
	u, err := a.Store.Row(ctx, "SELECT * FROM users WHERE id=?", uid)
	if err != nil || u == nil {
		return nil, "", err
	}
	if err := a.audit(ctx, nil, pyStr(u["username"]), "user.link_openwises", account, "invite"); err != nil {
		return nil, "", err
	}
	return u, a.tr(r, "账户已激活。请立即复制保存你的 key，它只显示这一次。"), nil
}
