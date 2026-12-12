package instanceweb

// node_admins.go — main-site accounts on this node (owner 2026-11-12/13):
//
//   - only the node owner administers the node, signing in through the main
//     site's owner check (admin_sso.go, admins row marked "!sso");
//   - co-admins are cancelled (owner 2026-11-13: 「应该取消共同管理员，只保留
//     openwises 账号统一」): rows marked "!acct:<account id>" from the short
//     co-admin release are ignored and their sessions end (App.admin);
//   - a node user can be linked to a main-site account (the user page's
//     「关联 OpenWises 账号」 card). Emails are resolved to account ids by the
//     centre (EmailLookupPath, signed with the node's sign-in key); only
//     verified emails resolve.

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

const (
	// coAdminHashPrefix marks the retired co-admin rows (never admitted).
	coAdminHashPrefix = "!acct:"
	emailLookupPath   = "/account/nodes/email-lookup"
)

var errLookupUnavailable = errors.New("instance: main-site lookup unavailable")

// userAccountLink is the main-site account linked to node user uid (nil:
// none).
func (a *App) userAccountLink(ctx context.Context, uid any) (map[string]any, error) {
	if _, err := a.Store.DB.ExecContext(ctx, marketAccountsSchema); err != nil {
		return nil, err
	}
	return a.Store.Row(ctx, "SELECT account_id,how,linked_at FROM market_accounts WHERE user_id=?", uid)
}

func emailLookupSig(secret, instance, email string, ts int64) string {
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte("owlookup1\n" + instance + "\n" + strings.ToLower(strings.TrimSpace(email)) + "\n" + strconv.FormatInt(ts, 10)))
	return hex.EncodeToString(m.Sum(nil))
}

// lookupAccountByEmail asks the centre which account a verified email
// belongs to ("" with nil error: no such verified account).
var lookupAccountByEmail = func(a *App, ctx context.Context, email string) (string, error) {
	center, instance, secret := a.nodeSSO(ctx)
	if secret == "" {
		return "", errLookupUnavailable
	}
	ts := a.nowUnix()
	email = strings.ToLower(strings.TrimSpace(email))
	form := url.Values{"instance_id": {instance}, "email": {email}, "ts": {strconv.FormatInt(ts, 10)}, "sig": {emailLookupSig(secret, instance, email, ts)}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, center+emailLookupPath, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	c := &http.Client{Timeout: a.HTTP.Timeout, Transport: a.HTTP.Transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := c.Do(req)
	if err != nil {
		return "", errLookupUnavailable
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	switch resp.StatusCode {
	case http.StatusOK:
		var out struct {
			AccountID string `json:"account_id"`
		}
		if json.Unmarshal(raw, &out) != nil || !mainAccountRe.MatchString(out.AccountID) {
			return "", errLookupUnavailable
		}
		return out.AccountID, nil
	case http.StatusNotFound:
		var out struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(raw, &out) == nil && out.Error == "no_account" {
			return "", nil
		}
	}
	return "", errLookupUnavailable
}

// resolveAccount turns the admin's input (a 32-hex account id or a
// verified email) into an account id; msg explains a failure.
func (a *App) resolveAccount(r *http.Request, in string) (id, msg string, err error) {
	in = strings.TrimSpace(in)
	if v := strings.ToLower(in); mainAccountRe.MatchString(v) {
		return v, "", nil
	}
	if !strings.Contains(in, "@") || len(in) > 254 {
		return "", a.nodeText(r, "请填写 openwises.com 账号的邮箱，或 32 位账号 ID。", "Enter the openwises.com account's email or its 32-character account ID."), nil
	}
	id, err = lookupAccountByEmail(a, r.Context(), in)
	switch {
	case errors.Is(err, errLookupUnavailable):
		return "", a.nodeText(r, "暂时连不上 OpenWises 主站，请稍后再试，或填写账号 ID。", "Cannot reach openwises.com right now. Try again later, or enter the account ID."), nil
	case err != nil:
		return "", "", err
	case id == "":
		return "", a.nodeText(r, "openwises.com 上没有用这个邮箱验证过的账号。", "No openwises.com account has verified this email."), nil
	}
	return id, "", nil
}
