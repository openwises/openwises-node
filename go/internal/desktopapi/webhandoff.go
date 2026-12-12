package desktopapi

// Desktop → website sign-in (owner 2026-11-20, design 2): a signed-in
// Desktop app asks for a one-time code for a fixed website target (the
// forum first), opens WebPath?code=… in the system browser, and the
// centre signs that browser in as the same account before sending it on.
// The code lives WebCodeTTL seconds, works once, is stored only as a
// SHA-256 digest and belongs to one grant: revoking the grant (or a
// password change, or disabling the account) ends every unused code.

import (
	"context"
	"database/sql"
	"errors"
	"strings"
)

// ScopeWebHandoff lets a sign-in open fixed OpenWises web pages already
// signed in. It is in the default set; grants made before it existed
// gain it on their next refresh (see upgradeScope).
const ScopeWebHandoff = "web:handoff"

// Web hand-off endpoints and limits.
const (
	WebHandoffAPI   = "web-handoff" // POST APIPrefix + WebHandoffAPI
	WebPath         = "/account/desktop/web"
	WebCodeTTL      = 60
	WebHandoffLimit = 10 // codes per minute per sign-in
	webPrefix       = "owdw_"
	webBodyMax      = 1024
)

// WebTargets are the only destinations a code may name: the forum, and
// "site" (a user-centre page under /account, Kris 11-23: the sharer's web
// entry from Desktop; the page path travels as return_to).
var WebTargets = []string{"forum", "site"}

// WebBodyMax is the largest web-handoff request body accepted.
func WebBodyMax() int64 { return webBodyMax }

// ValidWebTarget reports whether t is a known target.
func ValidWebTarget(t string) bool {
	for _, x := range WebTargets {
		if x == t {
			return true
		}
	}
	return false
}

// Web hand-off refusals.
var (
	ErrWebTarget = &Error{"invalid_target", 400, "不支持打开这个页面。", "This page cannot be opened from Desktop."}
	ErrWebCode   = &Error{"invalid_code", 400, "这个链接已失效（只能用一次，60 秒内有效）。请回到 OpenWises Desktop 再点一次。", "This link has expired (it works once, within 60 seconds). Go back to OpenWises Desktop and click again."}
)

// WebSchema is the additive DDL for the code table.
var WebSchema = []string{
	`CREATE TABLE IF NOT EXISTS desktop_web_codes(digest TEXT PRIMARY KEY,grant_id TEXT NOT NULL,customer_id TEXT NOT NULL,target TEXT NOT NULL,
    created INTEGER NOT NULL,expires_at INTEGER NOT NULL,used INTEGER NOT NULL DEFAULT 0)`,
	`CREATE INDEX IF NOT EXISTS desktop_web_codes_grant ON desktop_web_codes(grant_id)`,
	`CREATE INDEX IF NOT EXISTS desktop_web_codes_expires ON desktop_web_codes(expires_at)`,
}

func init() { Schema = append(Schema, WebSchema...) }

// legacyDefault is the default scope set before web:handoff existed.
var legacyDefault = []string{ScopeSubscriptions, ScopeWorkspaces, ScopeNodes}

// upgradeScopes are added to a grant that holds the whole original
// default set (scopes made after it: web:handoff, nodes:install and
// nodes:manage, sharer.go).
var upgradeScopes = []string{ScopeWebHandoff, ScopeNodeInstall}

// upgradeScope adds the upgradeScopes to a scope list that holds the
// whole pre-web default set (a grant made before those scopes existed).
func upgradeScope(scope string) (string, bool) {
	missing := false
	for _, s := range upgradeScopes {
		missing = missing || !HasScope(scope, s)
	}
	if !missing {
		return scope, false
	}
	for _, s := range legacyDefault {
		if !HasScope(scope, s) {
			return scope, false
		}
	}
	want := map[string]bool{}
	for _, s := range upgradeScopes {
		want[s] = true
	}
	for _, f := range strings.Fields(scope) {
		want[f] = true
	}
	var out []string
	for _, s := range KnownScopes {
		if want[s] {
			out = append(out, s)
		}
	}
	return strings.Join(out, " "), true
}

// NewWebCode issues a one-time code for target to grant g. The grant is
// checked again in the same transaction (revoked / disabled refuse).
func (s *Service) NewWebCode(g *Grant, target, ip string) (string, *Error, error) {
	if g == nil || !HasScope(g.Scope, ScopeWebHandoff) {
		return "", ErrInsufficientScope, nil
	}
	if !ValidWebTarget(target) {
		return "", ErrWebTarget, nil
	}
	now := s.Now()
	code := randToken(webPrefix)
	var refusal *Error
	err := s.Run(true, func(c *sql.Conn) error {
		ctx := context.Background()
		live, e, err := liveGrant(c, g.ID, now)
		if err != nil || e != nil {
			refusal = e
			return err
		}
		if _, err := c.ExecContext(ctx, `DELETE FROM desktop_web_codes WHERE expires_at<?`, now-3600); err != nil {
			return err
		}
		if _, err := c.ExecContext(ctx, `INSERT INTO desktop_web_codes(digest,grant_id,customer_id,target,created,expires_at,used) VALUES(?,?,?,?,?,?,0)`,
			Digest(code), live.ID, live.Customer, target, now, now+WebCodeTTL); err != nil {
			return err
		}
		return audit(c, now, live.Customer, "web.code", live.ID+" "+target, ip)
	})
	if err != nil {
		return "", nil, err
	}
	if refusal != nil {
		return "", refusal, nil
	}
	return code, nil, nil
}

// WebSignIn is a consumed code: the account and the target.
type WebSignIn struct {
	Customer, Target, Grant string
}

// ConsumeWebCode spends code (once) and returns its account and target.
// An unknown, used or expired code, or a grant that is no longer live,
// is ErrWebCode; a disabled account is ErrAccountDisabled.
func (s *Service) ConsumeWebCode(code, ip string) (*WebSignIn, *Error, error) {
	if !strings.HasPrefix(code, webPrefix) || len(code) > 100 {
		return nil, ErrWebCode, nil
	}
	now := s.Now()
	var out *WebSignIn
	var refusal *Error
	err := s.Run(true, func(c *sql.Conn) error {
		ctx := context.Background()
		var grant, uid, target string
		var expires, used int64
		err := c.QueryRowContext(ctx, `SELECT grant_id,customer_id,target,expires_at,used FROM desktop_web_codes WHERE digest=?`, Digest(code)).
			Scan(&grant, &uid, &target, &expires, &used)
		if errors.Is(err, sql.ErrNoRows) {
			refusal = ErrWebCode
			return nil
		}
		if err != nil {
			return err
		}
		if used != 0 || expires < now {
			refusal = ErrWebCode
			return nil
		}
		if _, err := c.ExecContext(ctx, `UPDATE desktop_web_codes SET used=1 WHERE digest=?`, Digest(code)); err != nil {
			return err
		}
		live, e, err := liveGrant(c, grant, now)
		if err != nil {
			return err
		}
		if e != nil {
			if e != ErrAccountDisabled {
				e = ErrWebCode
			}
			refusal = e
			return nil
		}
		if live.Customer != uid || !ValidWebTarget(target) {
			refusal = ErrWebCode
			return nil
		}
		out = &WebSignIn{Customer: uid, Target: target, Grant: grant}
		return audit(c, now, uid, "web.sign_in", "desktop web sign-in "+target+" "+grant, ip)
	})
	if err != nil {
		return nil, nil, err
	}
	return out, refusal, nil
}
