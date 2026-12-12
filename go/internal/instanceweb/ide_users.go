package instanceweb

import (
	"context"
	"database/sql"
	"fmt"
	"io"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Ports of the account-side functions the portal IDE / key / SSH routes
// call: users.reveal_current_own_key, users.submit_own_pubkey,
// ide.set_own_password and ide.configure_gateway. Host effects go through
// IdeHost (ide_deps.go).

// ideRevealOwnKey mirrors users.reveal_current_own_key(uid): uid comes
// from the authenticated session, never from the form.
func (a *App) ideRevealOwnKey(ctx context.Context, uid int64) (string, error) {
	var secret string
	err := a.usrTx(ctx, func(c *sql.Conn) error {
		u, err := a.usrGetUser(ctx, c, uid)
		if err != nil {
			return err
		}
		if pyStr(u["status"]) != "active" || (truthy(u["expires_at"]) && usrInt(u["expires_at"]) <= a.nowUnix()) {
			return userErr("账号当前不可用，无法查看 Key。")
		}
		plan, err := usrGetPlan(ctx, c, u["plan_id"])
		if err != nil {
			return err
		}
		group := pyStr(u["ugroup"])
		if a.Settings.SSHEnabled && effectiveSSH(u, plan) && u["ugroup"] != nil && (group == "all" || group == "claude") &&
			usrPyStrip(pyStr(u["ssh_pubkey"])) == "" {
			return userErr("请先提交自己的 SSH 公钥。")
		}
		k, err := usrRow(ctx, c, "SELECT key_id,secret_enc FROM gateway_keys WHERE user_id=?", uid)
		if err != nil {
			return err
		}
		if k == nil || !truthy(k["key_id"]) || !truthy(k["secret_enc"]) {
			return userErr("当前没有可用 Key，请联系管理员。")
		}
		secret, err = a.Store.Decrypt(ideBlob(k["secret_enc"]))
		if err != nil {
			return userErr("暂时无法读取 Key，请联系管理员。")
		}
		return a.audit(ctx, c, fmt.Sprintf("user:%d", uid), "key.reveal.own", pyStr(u["username"]), "User requested current own key")
	})
	if err != nil {
		return "", err
	}
	return secret, nil
}

// ideSubmitOwnPubkey mirrors users.submit_own_pubkey(uid, pubkey, actor):
// validate, install on the system account (creating it when missing and
// the account has a key), then store and audit. A failed install leaves
// the DB untouched apart from the failure audit.
func (a *App) ideSubmitOwnPubkey(ctx context.Context, uid int64, text, actor string) error {
	pubkey, err := usrCleanPubkey(text)
	if err != nil {
		return err
	}
	if pubkey == "" {
		return userErr("请粘贴公钥内容")
	}
	db := a.Store.DB
	u, err := a.usrGetUser(ctx, db, uid)
	if err != nil {
		return err
	}
	k, err := usrRow(ctx, db, "SELECT secret_enc FROM gateway_keys WHERE user_id=?", uid)
	if err != nil {
		return err
	}
	secret := ""
	if k != nil && truthy(k["secret_enc"]) {
		if secret, err = a.Store.Decrypt(ideBlob(k["secret_enc"])); err != nil {
			return err
		}
	}
	username := pyStr(u["username"])
	var ierr error
	if a.WorkspaceFiles != nil && ideUsername.MatchString(username) {
		// Root's ide-workspace-files-job writes ~/.ssh/authorized_keys as the
		// account itself (one key, replacing any earlier one).
		ierr = a.WorkspaceFiles.Run(ctx, []string{"--os-user", "u_" + username, "--op", "ssh-key"}, strings.NewReader(pubkey), io.Discard)
	} else {
		ierr = a.ideDeps().host.InstallPubkey(ctx, username, pubkey)
	}
	if ierr != nil && ideIsKind(ierr, "ProvisionError") && strings.Contains(ierr.Error(), "does not exist") && secret != "" {
		ierr = a.usrHost().ProvisionUser(ctx, username, pubkey, secret)
	}
	if ierr != nil {
		detail := ierr.Error()
		if r := []rune(detail); len(r) > 200 {
			detail = string(r[:200])
		}
		if err := a.audit(ctx, nil, "system", "ssh.pubkey_install_failed", username, detail); err != nil {
			return err
		}
		return userErr("公钥格式正确，但安装到服务器失败，请联系管理员")
	}
	return a.usrTx(ctx, func(c *sql.Conn) error {
		if _, err := c.ExecContext(ctx, "UPDATE users SET ssh_pubkey=? WHERE id=?", pubkey, uid); err != nil {
			return err
		}
		return a.audit(ctx, c, actor, "user.pubkey.self_submit", username, "")
	})
}

// ideDigit is str.isdigit for one rune: Nd plus the non-decimal digits
// Python counts (superscripts, circled digits ...), the same list Root's
// ide.validateOwnPassword uses.
func ideDigit(r rune) bool {
	if unicode.IsDigit(r) {
		return true
	}
	for _, p := range [][2]rune{{178, 179}, {185, 185}, {4969, 4977}, {6618, 6618}, {8304, 8304}, {8308, 8313}, {8320, 8329}, {9312, 9320}, {9332, 9340}, {9352, 9360}, {9450, 9450}, {9461, 9469}, {9471, 9471}, {10102, 10110}, {10112, 10120}, {10122, 10130}, {68160, 68163}, {69216, 69224}, {69714, 69722}, {127232, 127242}} {
		if r >= p[0] && r <= p[1] {
			return true
		}
	}
	return false
}

// ideValidateNewPassword mirrors ide._validate_new_password.
func ideValidateNewPassword(p string) error {
	if utf8.RuneCountInString(p) < 8 {
		return IdeErr("新密码至少 8 位")
	}
	letter, digit := false, false
	for _, r := range p {
		letter = letter || unicode.IsLetter(r)
		digit = digit || ideDigit(r)
	}
	if !letter || !digit {
		return IdeErr("新密码需同时包含字母和数字")
	}
	bad := len(p) > 72
	for _, r := range p {
		bad = bad || r < 32 || r == 127
	}
	if bad {
		return IdeErr("密码不能超过 72 字节，且不能包含换行或控制字符")
	}
	return nil
}

// ideSetOwnPassword mirrors ide.set_own_password(uid, username, new); the
// caller has already reauthenticated the portal account.
func (a *App) ideSetOwnPassword(ctx context.Context, uid int64, username, pw string) error {
	deps := a.ideDeps()
	if deps.password != nil {
		return deps.password(ctx, uid, username, pw)
	}
	unlock := a.ideLock(uid)
	defer unlock()
	if !a.Settings.IDEEnabled {
		return IdeErr("服务器当前未开放网页 IDE")
	}
	elig, err := a.usrIDEEligibility(ctx, uid)
	if err != nil {
		return err
	}
	if elig != "" {
		return IdeErr(elig)
	}
	u, err := usrRow(ctx, a.Store.DB, "SELECT username FROM users WHERE id=?", uid)
	if err != nil {
		return err
	}
	if u == nil || pyStr(u["username"]) != username {
		return IdeErr("IDE 用户身份不匹配")
	}
	row, err := a.usrGetIDE(ctx, uid)
	if err != nil {
		return err
	}
	if row == nil {
		return IdeErr("工作台尚未开通，请联系管理员检查开通状态")
	}
	if err := ideValidateNewPassword(pw); err != nil {
		return err
	}
	hashed, err := hashPassword(pw)
	if err != nil {
		return err
	}
	sys, err := usrSystemUsername(username)
	if err != nil {
		return err
	}
	if err := deps.host.WriteCodeServerConfig(ctx, sys, usrInt(row["port"]), pw); err != nil {
		return err
	}
	actor := fmt.Sprintf("user:%d", uid)
	err = a.usrTx(ctx, func(c *sql.Conn) error {
		if _, err := c.ExecContext(ctx, "UPDATE ide_access SET pw_hash=?,secret_enc=NULL,temp=0,updated_at=? WHERE user_id=?",
			hashed, a.nowUnix(), uid); err != nil {
			return err
		}
		return a.audit(ctx, c, actor, "ide.password_self_set", username, "Portal account reauthenticated")
	})
	if err != nil {
		return err
	}
	if err := deps.host.RestartIDE(ctx, sys); err != nil {
		if !ideIsKind(err, "IdeError") {
			return err
		}
		if err := a.audit(ctx, nil, actor, "ide.password_restart_failed", username, "Password saved; service start needs retry"); err != nil {
			return err
		}
		return IdeErr("IDE 密码已保存，但工作台启动失败，请联系管理员恢复服务；无需提供你的密码。")
	}
	return nil
}

// ideConfigureGateway mirrors ide.configure_gateway(uid, username): false
// when the account's group has no Claude access.
func (a *App) ideConfigureGateway(ctx context.Context, uid int64, username string) (bool, error) {
	elig, err := a.usrIDEEligibility(ctx, uid)
	if err != nil {
		return false, err
	}
	if elig != "" {
		return false, IdeErr(elig)
	}
	row, err := usrRow(ctx, a.Store.DB, "SELECT u.username,u.ugroup,k.secret_enc FROM users u "+
		"JOIN gateway_keys k ON k.user_id=u.id WHERE u.id=?", uid)
	if err != nil {
		return false, err
	}
	if row == nil || pyStr(row["username"]) != username {
		return false, IdeErr("IDE 用户身份不匹配")
	}
	if g := pyStr(row["ugroup"]); row["ugroup"] == nil || (g != "all" && g != "claude") {
		return false, nil
	}
	if err := a.ideDeps().host.ApplyClaudeConfig(ctx, uid, username); err != nil {
		return false, err
	}
	if err := a.audit(ctx, nil, "system", "ide.gateway_configured", username, "private user settings; no credentials logged"); err != nil {
		return false, err
	}
	return true, nil
}
