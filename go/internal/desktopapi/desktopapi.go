// Package desktopapi is the centre side of "Sign in with OpenWises" for
// the OpenWises Desktop app (owner 2026-11-11, Desktop 0.1.2) and the
// token checks of its read-only API. Contract: docs/desktop-api.md.
//
// OAuth 2.0 authorization code + PKCE (S256) for one public client
// (ClientID, no secret), redirect to a loopback 127.0.0.1 port or the
// app's openwises://oauth scheme (RFC 8252). One consent = one grant;
// every code, access token and refresh token belongs to a grant, and
// revoking a grant ends all of them. Refresh tokens rotate on every use;
// presenting an already-rotated refresh token (or an already-used code)
// revokes the whole grant (replay). Only SHA-256 digests of codes and
// tokens are stored.
//
// A grant also ends when the account's credential changes (password
// change or reset: the grant keeps a digest of the stored credential at
// consent time) or when the account is disabled.
package desktopapi

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// Client and endpoints.
const (
	ClientID      = "openwises-desktop-app"
	AuthorizePath = "/oauth/authorize"
	TokenPath     = "/oauth/token"
	RevokePath    = "/oauth/revoke"
	APIPrefix     = "/api/desktop/v1/"
	// AppRedirect is the app's custom-scheme redirect URI.
	AppRedirect = "openwises://oauth"
)

// Scopes.
const (
	ScopeSubscriptions = "subscriptions:read"
	ScopeWorkspaces    = "workspaces:read"
	ScopeNodes         = "nodes:read"
)

// AllScopes in canonical order.
var AllScopes = []string{ScopeSubscriptions, ScopeWorkspaces, ScopeNodes, ScopeWebHandoff}

// Lifetimes (seconds).
const (
	RequestTTL  = 1800       // a pending authorization request (sign-in in between)
	CodeTTL     = 120        // authorization code
	AccessTTL   = 3600       // access token
	RefreshTTL  = 30 * 86400 // each refresh token (sliding)
	GrantMaxAge = 180 * 86400
)

// Token prefixes (opaque; the app must not parse them).
const (
	accessPrefix  = "owda_"
	refreshPrefix = "owdr_"
	codePrefix    = "owdc_"
)

// Schema is the additive DDL (applied with the portal core tables).
var Schema = []string{
	`CREATE TABLE IF NOT EXISTS desktop_auth_requests(id TEXT PRIMARY KEY,redirect_uri TEXT NOT NULL,scope TEXT NOT NULL,
    state TEXT NOT NULL,challenge TEXT NOT NULL,created INTEGER NOT NULL,expires_at INTEGER NOT NULL)`,
	`CREATE TABLE IF NOT EXISTS desktop_grants(id TEXT PRIMARY KEY,customer_id TEXT NOT NULL,scope TEXT NOT NULL,stamp TEXT NOT NULL,
    created INTEGER NOT NULL,expires_at INTEGER NOT NULL,revoked INTEGER NOT NULL DEFAULT 0,last_used INTEGER NOT NULL DEFAULT 0)`,
	`CREATE INDEX IF NOT EXISTS desktop_grants_customer ON desktop_grants(customer_id)`,
	`CREATE TABLE IF NOT EXISTS desktop_codes(digest TEXT PRIMARY KEY,grant_id TEXT NOT NULL,redirect_uri TEXT NOT NULL,
    challenge TEXT NOT NULL,expires_at INTEGER NOT NULL,used INTEGER NOT NULL DEFAULT 0)`,
	`CREATE TABLE IF NOT EXISTS desktop_tokens(digest TEXT PRIMARY KEY,grant_id TEXT NOT NULL,kind TEXT NOT NULL,scope TEXT NOT NULL,
    expires_at INTEGER NOT NULL,used INTEGER NOT NULL DEFAULT 0,created INTEGER NOT NULL)`,
	`CREATE INDEX IF NOT EXISTS desktop_tokens_grant ON desktop_tokens(grant_id)`,
	`CREATE TABLE IF NOT EXISTS desktop_audit(at INTEGER NOT NULL,customer_id TEXT NOT NULL,event TEXT NOT NULL,detail TEXT NOT NULL,ip TEXT NOT NULL)`,
	`CREATE INDEX IF NOT EXISTS desktop_audit_customer ON desktop_audit(customer_id,at)`,
}

// Runner runs op in one plane-guarded transaction (portal withPlane).
type Runner func(write bool, op func(*sql.Conn) error) error

// Service is the store over the centre accounts database.
type Service struct {
	Run Runner
	Now func() int64
}

// Error is an OAuth / API refusal with zh/en text.
type Error struct {
	Code   string
	Status int
	Zh, En string
}

func (e *Error) Error() string { return e.Code }

// Text is the message in lang.
func (e *Error) Text(lang string) string {
	if lang == "en" {
		return e.En
	}
	return e.Zh
}

// OAuth errors (RFC 6749 §4.1.2.1 / §5.2).
var (
	ErrInvalidRequest  = &Error{"invalid_request", 400, "登录请求无效，请回到 OpenWises Desktop 重新登录。", "The sign-in request is not valid. Go back to OpenWises Desktop and sign in again."}
	ErrInvalidClient   = &Error{"invalid_client", 401, "未知的应用。", "Unknown application."}
	ErrInvalidGrant    = &Error{"invalid_grant", 400, "登录已失效，请重新登录。", "Your sign-in has expired. Sign in again."}
	ErrUnsupportedType = &Error{"unsupported_grant_type", 400, "不支持的登录方式。", "Unsupported grant type."}
	ErrUnsupportedResp = &Error{"unsupported_response_type", 400, "不支持的登录方式。", "Unsupported response type."}
	ErrInvalidScope    = &Error{"invalid_scope", 400, "请求的权限无效。", "The requested access is not valid."}
	ErrAccessDenied    = &Error{"access_denied", 400, "你拒绝了授权。", "You denied the request."}
	ErrInvalidRedirect = &Error{"invalid_request", 400, "回调地址无效，请回到 OpenWises Desktop 重新登录。", "The callback address is not valid. Go back to OpenWises Desktop and sign in again."}
	ErrRequestExpired  = &Error{"invalid_request", 400, "登录页面已过期，请回到 OpenWises Desktop 重新登录。", "This sign-in page has expired. Go back to OpenWises Desktop and sign in again."}
)

// API errors (docs/desktop-api.md §2.1).
var (
	ErrInvalidToken      = &Error{"invalid_token", 401, "登录已失效，请重新登录。", "Your sign-in has expired. Sign in again."}
	ErrInsufficientScope = &Error{"insufficient_scope", 403, "这项内容需要重新授权，请重新登录。", "This needs a new authorization. Sign in again."}
	ErrAccountDisabled   = &Error{"account_disabled", 403, "账号已停用，请联系平台。", "This account is disabled. Contact OpenWises."}
	ErrNotFound          = &Error{"not_found", 404, "找不到这项订阅。", "Subscription not found."}
	ErrMethod            = &Error{"method_not_allowed", 405, "不支持的请求方式。", "Method not allowed."}
	ErrRateLimited       = &Error{"rate_limited", 429, "请求太频繁，请稍后再试。", "Too many requests. Try again shortly."}
	ErrUnavailable       = &Error{"unavailable", 503, "服务暂时不可用，请稍后重试。", "Temporarily unavailable. Try again later."}
)

var (
	stateRe     = regexp.MustCompile(`^[A-Za-z0-9._~-]{16,256}$`)
	challengeRe = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
	verifierRe  = regexp.MustCompile(`^[A-Za-z0-9._~-]{43,128}$`)
	requestIDRe = regexp.MustCompile(`^ar_[0-9a-f]{32}$`)
)

// ValidRequestID reports whether id has the pending-request shape.
func ValidRequestID(id string) bool { return requestIDRe.MatchString(id) }

// ValidRedirect reports whether uri is an accepted redirect URI:
// exactly http://127.0.0.1:<1024-65535>/callback or openwises://oauth.
func ValidRedirect(uri string) bool {
	if uri == AppRedirect {
		return true
	}
	const prefix = "http://127.0.0.1:"
	if !strings.HasPrefix(uri, prefix) || !strings.HasSuffix(uri, "/callback") {
		return false
	}
	port := strings.TrimSuffix(strings.TrimPrefix(uri, prefix), "/callback")
	if port == "" || len(port) > 5 || port[0] == '0' {
		return false
	}
	n, err := strconv.Atoi(port)
	if err != nil || strconv.Itoa(n) != port {
		return false
	}
	return n >= 1024 && n <= 65535
}

// RedirectOrigin is the form-action source for the consent page's POST
// (the browser follows the 302 to the redirect URI).
func RedirectOrigin(uri string) string {
	if uri == AppRedirect {
		return "openwises:"
	}
	return strings.TrimSuffix(uri, "/callback")
}

// ParseScope returns the canonical scope list (nil when invalid). An
// empty value is the default set (AllScopes; keys:handoff only when named).
func ParseScope(raw string) []string {
	fields := strings.Fields(raw)
	if len(fields) == 0 {
		return append([]string(nil), AllScopes...)
	}
	want := map[string]bool{}
	for _, f := range fields {
		known := false
		for _, s := range KnownScopes {
			known = known || s == f
		}
		if !known {
			return nil
		}
		want[f] = true
	}
	var out []string
	for _, s := range KnownScopes {
		if want[s] {
			out = append(out, s)
		}
	}
	return out
}

// HasScope reports whether the space-separated scope list has s.
func HasScope(list, s string) bool {
	for _, f := range strings.Fields(list) {
		if f == s {
			return true
		}
	}
	return false
}

// AuthRequest is a validated authorization request.
type AuthRequest struct {
	ID, RedirectURI, Scope, State, Challenge string
}

// ParseAuthorize validates the authorization request. redirectable is
// true once client_id and redirect_uri are valid (errors may then be
// sent back to the app; otherwise only a page is shown).
func ParseAuthorize(q url.Values) (req *AuthRequest, redirectable bool, err *Error) {
	for k, v := range q {
		if len(v) != 1 && k != "lang" {
			return nil, false, ErrInvalidRequest
		}
	}
	if q.Get("client_id") != ClientID {
		return nil, false, ErrInvalidClient
	}
	redirect := q.Get("redirect_uri")
	if !ValidRedirect(redirect) {
		return nil, false, ErrInvalidRedirect
	}
	req = &AuthRequest{RedirectURI: redirect, State: q.Get("state")}
	if !stateRe.MatchString(req.State) {
		// A bad state cannot be echoed back safely.
		return nil, false, ErrInvalidRequest
	}
	if q.Get("response_type") != "code" {
		return req, true, ErrUnsupportedResp
	}
	if q.Get("code_challenge_method") != "S256" || !challengeRe.MatchString(q.Get("code_challenge")) {
		return req, true, ErrInvalidRequest
	}
	req.Challenge = q.Get("code_challenge")
	scopes := ParseScope(q.Get("scope"))
	if scopes == nil {
		return req, true, ErrInvalidScope
	}
	req.Scope = strings.Join(scopes, " ")
	return req, true, nil
}

// ErrorRedirect is the redirect URI carrying an OAuth error.
func ErrorRedirect(redirectURI, state string, e *Error, lang string) string {
	q := url.Values{"error": {e.Code}, "state": {state}}
	if e != ErrAccessDenied {
		q.Set("error_description", e.Text(lang))
	}
	return redirectURI + "?" + q.Encode()
}

func randHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

func randToken(prefix string) string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return prefix + base64.RawURLEncoding.EncodeToString(b)
}

// Digest is the stored form of a code or token.
func Digest(v string) string {
	s := sha256.Sum256([]byte(v))
	return hex.EncodeToString(s[:])
}

func challengeOf(verifier string) string {
	s := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(s[:])
}

// credentialStamp is the digest of the stored credential column (an
// OAuth-only account has none: the digest of "").
func credentialStamp(c *sql.Conn, uid string) (stamp string, ok bool, disabled bool, err error) {
	var pw sql.NullString
	var dis int64
	var role string
	err = c.QueryRowContext(context.Background(), `SELECT password,disabled,role FROM accounts WHERE id=?`, uid).Scan(&pw, &dis, &role)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, false, nil
	}
	if err != nil {
		return "", false, false, err
	}
	if role != "buyer" {
		return "", false, false, nil
	}
	return Digest("owd-stamp\n" + pw.String), true, dis != 0, nil
}

// SaveRequest stores a pending authorization request and returns its id.
func (s *Service) SaveRequest(req *AuthRequest) (string, error) {
	id := "ar_" + randHex(16)
	now := s.Now()
	err := s.Run(true, func(c *sql.Conn) error {
		ctx := context.Background()
		if _, err := c.ExecContext(ctx, `DELETE FROM desktop_auth_requests WHERE expires_at<?`, now); err != nil {
			return err
		}
		_, err := c.ExecContext(ctx, `INSERT INTO desktop_auth_requests(id,redirect_uri,scope,state,challenge,created,expires_at) VALUES(?,?,?,?,?,?,?)`,
			id, req.RedirectURI, req.Scope, req.State, req.Challenge, now, now+RequestTTL)
		return err
	})
	return id, err
}

// LoadRequest returns a live pending request (nil when unknown/expired).
func (s *Service) LoadRequest(id string) (*AuthRequest, error) {
	if !ValidRequestID(id) {
		return nil, nil
	}
	var req *AuthRequest
	err := s.Run(false, func(c *sql.Conn) error {
		r := AuthRequest{ID: id}
		err := c.QueryRowContext(context.Background(), `SELECT redirect_uri,scope,state,challenge FROM desktop_auth_requests WHERE id=? AND expires_at>=?`,
			id, s.Now()).Scan(&r.RedirectURI, &r.Scope, &r.State, &r.Challenge)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err == nil {
			req = &r
		}
		return err
	})
	return req, err
}

// Decide consumes the pending request id for customer uid and returns
// the redirect URI with a code (allow) or access_denied. A consumed or
// expired request returns (nil, nil).
func (s *Service) Decide(id, uid string, allow bool, ip string) (string, error) {
	var out string
	now := s.Now()
	err := s.Run(true, func(c *sql.Conn) error {
		ctx := context.Background()
		var req AuthRequest
		err := c.QueryRowContext(ctx, `SELECT redirect_uri,scope,state,challenge FROM desktop_auth_requests WHERE id=? AND expires_at>=?`,
			id, now).Scan(&req.RedirectURI, &req.Scope, &req.State, &req.Challenge)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if _, err := c.ExecContext(ctx, `DELETE FROM desktop_auth_requests WHERE id=?`, id); err != nil {
			return err
		}
		if !allow {
			out = ErrorRedirect(req.RedirectURI, req.State, ErrAccessDenied, "")
			return audit(c, now, uid, "consent.deny", req.Scope, ip)
		}
		stamp, ok, disabled, err := credentialStamp(c, uid)
		if err != nil {
			return err
		}
		if !ok || disabled {
			out = ErrorRedirect(req.RedirectURI, req.State, ErrAccessDenied, "")
			return nil
		}
		grant := "dg_" + randHex(16)
		if _, err := c.ExecContext(ctx, `INSERT INTO desktop_grants(id,customer_id,scope,stamp,created,expires_at,revoked,last_used) VALUES(?,?,?,?,?,?,0,0)`,
			grant, uid, req.Scope, stamp, now, now+GrantMaxAge); err != nil {
			return err
		}
		code := randToken(codePrefix)
		if _, err := c.ExecContext(ctx, `DELETE FROM desktop_codes WHERE expires_at<?`, now-86400); err != nil {
			return err
		}
		if _, err := c.ExecContext(ctx, `INSERT INTO desktop_codes(digest,grant_id,redirect_uri,challenge,expires_at,used) VALUES(?,?,?,?,?,0)`,
			Digest(code), grant, req.RedirectURI, req.Challenge, now+CodeTTL); err != nil {
			return err
		}
		out = req.RedirectURI + "?" + url.Values{"code": {code}, "state": {req.State}}.Encode()
		return audit(c, now, uid, "consent.allow", grant+" "+req.Scope, ip)
	})
	return out, err
}

// TokenResponse is the token endpoint's success body.
type TokenResponse struct {
	AccessToken           string `json:"access_token"`
	TokenType             string `json:"token_type"`
	ExpiresIn             int64  `json:"expires_in"`
	RefreshToken          string `json:"refresh_token"`
	RefreshTokenExpiresIn int64  `json:"refresh_token_expires_in"`
	Scope                 string `json:"scope"`
}

// Token handles the token endpoint form (grant_type authorization_code
// or refresh_token). The *Error is the OAuth refusal; error is internal.
func (s *Service) Token(form url.Values, ip string) (*TokenResponse, *Error, error) {
	for _, v := range form {
		if len(v) != 1 {
			return nil, ErrInvalidRequest, nil
		}
	}
	if form.Get("client_id") != ClientID {
		return nil, ErrInvalidClient, nil
	}
	switch form.Get("grant_type") {
	case "authorization_code":
		return s.exchangeCode(form, ip)
	case "refresh_token":
		return s.refresh(form, ip)
	case "":
		return nil, ErrInvalidRequest, nil
	}
	return nil, ErrUnsupportedType, nil
}

// grantRow is a live grant (with its account checks done).
type grantRow struct {
	ID, Customer, Scope string
}

// liveGrant loads grant id and checks expiry, revocation, the account
// and its credential stamp. A failing check revokes the grant.
func liveGrant(c *sql.Conn, id string, now int64) (*grantRow, *Error, error) {
	ctx := context.Background()
	var g grantRow
	var stamp string
	var expires, revoked int64
	err := c.QueryRowContext(ctx, `SELECT id,customer_id,scope,stamp,expires_at,revoked FROM desktop_grants WHERE id=?`, id).
		Scan(&g.ID, &g.Customer, &g.Scope, &stamp, &expires, &revoked)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrInvalidToken, nil
	}
	if err != nil {
		return nil, nil, err
	}
	if revoked != 0 || expires < now {
		return nil, ErrInvalidToken, nil
	}
	cur, ok, disabled, err := credentialStamp(c, g.Customer)
	if err != nil {
		return nil, nil, err
	}
	if !ok || subtle.ConstantTimeCompare([]byte(cur), []byte(stamp)) != 1 {
		return nil, ErrInvalidToken, revokeGrant(c, g.ID)
	}
	if disabled {
		return nil, ErrAccountDisabled, nil
	}
	return &g, nil, nil
}

func revokeGrant(c *sql.Conn, id string) error {
	ctx := context.Background()
	if _, err := c.ExecContext(ctx, `UPDATE desktop_grants SET revoked=1 WHERE id=?`, id); err != nil {
		return err
	}
	_, err := c.ExecContext(ctx, `DELETE FROM desktop_tokens WHERE grant_id=? AND kind='access'`, id)
	return err
}

func issue(c *sql.Conn, g *grantRow, scope string, now int64) (*TokenResponse, error) {
	ctx := context.Background()
	if _, err := c.ExecContext(ctx, `DELETE FROM desktop_tokens WHERE expires_at<?`, now); err != nil {
		return nil, err
	}
	at, rt := randToken(accessPrefix), randToken(refreshPrefix)
	for _, t := range []struct {
		v, kind string
		ttl     int64
	}{{at, "access", AccessTTL}, {rt, "refresh", RefreshTTL}} {
		if _, err := c.ExecContext(ctx, `INSERT INTO desktop_tokens(digest,grant_id,kind,scope,expires_at,used,created) VALUES(?,?,?,?,?,0,?)`,
			Digest(t.v), g.ID, t.kind, scope, now+t.ttl, now); err != nil {
			return nil, err
		}
	}
	if _, err := c.ExecContext(ctx, `UPDATE desktop_grants SET last_used=? WHERE id=?`, now, g.ID); err != nil {
		return nil, err
	}
	return &TokenResponse{AccessToken: at, TokenType: "Bearer", ExpiresIn: AccessTTL, RefreshToken: rt,
		RefreshTokenExpiresIn: RefreshTTL, Scope: scope}, nil
}

// runRefusable runs op in a write transaction; a refusal still commits
// (its revocations on replay) and is returned as the *Error.
func (s *Service) runRefusable(op func(c *sql.Conn) (*TokenResponse, *Error, error)) (*TokenResponse, *Error, error) {
	var resp *TokenResponse
	var refusal *Error
	err := s.Run(true, func(c *sql.Conn) error {
		r, e, err := op(c)
		resp, refusal = r, e
		return err
	})
	if err != nil {
		return nil, nil, err
	}
	return resp, refusal, nil
}

func (s *Service) exchangeCode(form url.Values, ip string) (*TokenResponse, *Error, error) {
	code, redirect, verifier := form.Get("code"), form.Get("redirect_uri"), form.Get("code_verifier")
	if code == "" || redirect == "" || !verifierRe.MatchString(verifier) {
		return nil, ErrInvalidRequest, nil
	}
	now := s.Now()
	return s.runRefusable(func(c *sql.Conn) (*TokenResponse, *Error, error) {
		ctx := context.Background()
		var grant, wantRedirect, challenge string
		var expires, used int64
		err := c.QueryRowContext(ctx, `SELECT grant_id,redirect_uri,challenge,expires_at,used FROM desktop_codes WHERE digest=?`, Digest(code)).
			Scan(&grant, &wantRedirect, &challenge, &expires, &used)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrInvalidGrant, nil
		}
		if err != nil {
			return nil, nil, err
		}
		if used != 0 {
			// A replayed code: end everything issued from it.
			var uid string
			_ = c.QueryRowContext(ctx, `SELECT customer_id FROM desktop_grants WHERE id=?`, grant).Scan(&uid)
			if err := revokeGrant(c, grant); err != nil {
				return nil, nil, err
			}
			if _, err := c.ExecContext(ctx, `DELETE FROM desktop_tokens WHERE grant_id=?`, grant); err != nil {
				return nil, nil, err
			}
			return nil, ErrInvalidGrant, audit(c, now, uid, "code.reuse_revoked", grant, ip)
		}
		if _, err := c.ExecContext(ctx, `UPDATE desktop_codes SET used=1 WHERE digest=?`, Digest(code)); err != nil {
			return nil, nil, err
		}
		if expires < now || redirect != wantRedirect ||
			subtle.ConstantTimeCompare([]byte(challengeOf(verifier)), []byte(challenge)) != 1 {
			if err := revokeGrant(c, grant); err != nil {
				return nil, nil, err
			}
			return nil, ErrInvalidGrant, nil
		}
		g, refusal, err := liveGrant(c, grant, now)
		if err != nil || refusal != nil {
			if refusal != nil {
				refusal = ErrInvalidGrant
			}
			return nil, refusal, err
		}
		resp, err := issue(c, g, g.Scope, now)
		if err != nil {
			return nil, nil, err
		}
		return resp, nil, audit(c, now, g.Customer, "token.issue", g.ID, ip)
	})
}

func (s *Service) refresh(form url.Values, ip string) (*TokenResponse, *Error, error) {
	rt := form.Get("refresh_token")
	if !strings.HasPrefix(rt, refreshPrefix) {
		return nil, ErrInvalidGrant, nil
	}
	now := s.Now()
	return s.runRefusable(func(c *sql.Conn) (*TokenResponse, *Error, error) {
		ctx := context.Background()
		var grant, scope string
		var expires, used int64
		err := c.QueryRowContext(ctx, `SELECT grant_id,scope,expires_at,used FROM desktop_tokens WHERE digest=? AND kind='refresh'`, Digest(rt)).
			Scan(&grant, &scope, &expires, &used)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrInvalidGrant, nil
		}
		if err != nil {
			return nil, nil, err
		}
		if used != 0 {
			var uid string
			_ = c.QueryRowContext(ctx, `SELECT customer_id FROM desktop_grants WHERE id=?`, grant).Scan(&uid)
			if err := revokeGrant(c, grant); err != nil {
				return nil, nil, err
			}
			if _, err := c.ExecContext(ctx, `DELETE FROM desktop_tokens WHERE grant_id=?`, grant); err != nil {
				return nil, nil, err
			}
			return nil, ErrInvalidGrant, audit(c, now, uid, "refresh.reuse_revoked", grant, ip)
		}
		if expires < now {
			return nil, ErrInvalidGrant, nil
		}
		g, refusal, err := liveGrant(c, grant, now)
		if err != nil || refusal != nil {
			if refusal != nil {
				refusal = ErrInvalidGrant
			}
			return nil, refusal, err
		}
		if up, changed := upgradeScope(scope); changed {
			// A grant made before web:handoff / nodes:install existed gains them here.
			gs, _ := upgradeScope(g.Scope)
			if _, err := c.ExecContext(ctx, `UPDATE desktop_grants SET scope=? WHERE id=?`, gs, g.ID); err != nil {
				return nil, nil, err
			}
			scope = up
		}
		if raw, ok := form["scope"]; ok {
			narrowed := ParseScope(raw[0])
			if narrowed == nil || strings.TrimSpace(raw[0]) == "" {
				return nil, ErrInvalidScope, nil
			}
			for _, sc := range narrowed {
				if !HasScope(scope, sc) {
					return nil, ErrInvalidScope, nil
				}
			}
			scope = strings.Join(narrowed, " ")
		}
		if _, err := c.ExecContext(ctx, `UPDATE desktop_tokens SET used=1 WHERE digest=?`, Digest(rt)); err != nil {
			return nil, nil, err
		}
		resp, err := issue(c, g, scope, now)
		if err != nil {
			return nil, nil, err
		}
		return resp, nil, audit(c, now, g.Customer, "token.refresh", g.ID, ip)
	})
}

// Revoke ends the grant of token (access or refresh); unknown tokens are
// ignored (RFC 7009).
func (s *Service) Revoke(token, ip string) error {
	if token == "" {
		return nil
	}
	now := s.Now()
	return s.Run(true, func(c *sql.Conn) error {
		ctx := context.Background()
		var grant string
		err := c.QueryRowContext(ctx, `SELECT grant_id FROM desktop_tokens WHERE digest=?`, Digest(token)).Scan(&grant)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		var uid string
		_ = c.QueryRowContext(ctx, `SELECT customer_id FROM desktop_grants WHERE id=?`, grant).Scan(&uid)
		if err := revokeGrant(c, grant); err != nil {
			return err
		}
		if _, err := c.ExecContext(ctx, `DELETE FROM desktop_tokens WHERE grant_id=?`, grant); err != nil {
			return err
		}
		return audit(c, now, uid, "revoke", grant, ip)
	})
}

// Grant is an authenticated API caller.
type Grant struct {
	ID, Customer, Scope string
	// TestMode: this request came from an app in its hidden 「测试模式」
	// (header X-OpenWises-Test-Mode: 1; set by the portal per request).
	TestMode bool
}

// TestModeHeader is the request header of an app in 测试模式.
const TestModeHeader = "X-OpenWises-Test-Mode"

// Authenticate checks a bearer access token.
func (s *Service) Authenticate(token string) (*Grant, *Error, error) {
	if !strings.HasPrefix(token, accessPrefix) || len(token) > 100 {
		return nil, ErrInvalidToken, nil
	}
	now := s.Now()
	var out *Grant
	var refusal *Error
	// A write transaction: a changed credential revokes the grant here.
	err := s.Run(true, func(c *sql.Conn) error {
		var grant, scope string
		var expires int64
		err := c.QueryRowContext(context.Background(), `SELECT grant_id,scope,expires_at FROM desktop_tokens WHERE digest=? AND kind='access'`, Digest(token)).
			Scan(&grant, &scope, &expires)
		if errors.Is(err, sql.ErrNoRows) {
			refusal = ErrInvalidToken
			return nil
		}
		if err != nil {
			return err
		}
		if expires < now {
			refusal = ErrInvalidToken
			return nil
		}
		g, e, err := liveGrant(c, grant, now)
		if err != nil || e != nil {
			refusal = e
			return err
		}
		out = &Grant{ID: g.ID, Customer: g.Customer, Scope: scope}
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	return out, refusal, nil
}

// Audit records an API event (never a token value).
func (s *Service) Audit(uid, event, detail, ip string) error {
	return s.Run(true, func(c *sql.Conn) error { return audit(c, s.Now(), uid, event, detail, ip) })
}

func audit(c *sql.Conn, now int64, uid, event, detail, ip string) error {
	if len(detail) > 300 {
		detail = detail[:300]
	}
	_, err := c.ExecContext(context.Background(), `INSERT INTO desktop_audit(at,customer_id,event,detail,ip) VALUES(?,?,?,?,?)`, now, uid, event, detail, ClientIP(ip))
	return err
}

// ClientIP normalises a peer address ("" when unusable).
func ClientIP(v string) string {
	v = strings.TrimSpace(v)
	if host, _, err := net.SplitHostPort(v); err == nil {
		v = host
	}
	if ip := net.ParseIP(v); ip != nil {
		return ip.String()
	}
	return ""
}
