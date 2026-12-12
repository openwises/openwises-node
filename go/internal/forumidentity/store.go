package forumidentity

import (
	"context"
	"database/sql"
	"errors"
	"net/url"
)

// These additive tables belong only to the fixed forum client. No desktop,
// account, credential or browser-session record is changed by this package.
var Schema = []string{
	`CREATE TABLE IF NOT EXISTS forum_identity_requests(id TEXT PRIMARY KEY,client_id TEXT NOT NULL,
redirect_uri TEXT NOT NULL,scope TEXT NOT NULL,state TEXT NOT NULL,challenge TEXT NOT NULL,
binding TEXT NOT NULL,lang TEXT NOT NULL,created INTEGER NOT NULL,expires_at INTEGER NOT NULL)`,
	`CREATE INDEX IF NOT EXISTS forum_identity_requests_expiry ON forum_identity_requests(expires_at)`,
	`CREATE TABLE IF NOT EXISTS forum_identity_grants(id TEXT PRIMARY KEY,client_id TEXT NOT NULL,
uid TEXT NOT NULL,session_hash TEXT NOT NULL,stamp TEXT NOT NULL,scope TEXT NOT NULL,lang TEXT NOT NULL,
created INTEGER NOT NULL,expires_at INTEGER NOT NULL,revoked INTEGER NOT NULL DEFAULT 0)`,
	`CREATE INDEX IF NOT EXISTS forum_identity_grants_parent ON forum_identity_grants(client_id,session_hash)`,
	`CREATE INDEX IF NOT EXISTS forum_identity_grants_subject ON forum_identity_grants(client_id,uid)`,
	`CREATE TABLE IF NOT EXISTS forum_identity_codes(digest TEXT PRIMARY KEY,client_id TEXT NOT NULL,
grant_id TEXT NOT NULL,redirect_uri TEXT NOT NULL,challenge TEXT NOT NULL,state TEXT NOT NULL,
expires_at INTEGER NOT NULL,used INTEGER NOT NULL DEFAULT 0)`,
	`CREATE TABLE IF NOT EXISTS forum_identity_tokens(digest TEXT PRIMARY KEY,client_id TEXT NOT NULL,
grant_id TEXT NOT NULL,expires_at INTEGER NOT NULL,created INTEGER NOT NULL)`,
	`CREATE INDEX IF NOT EXISTS forum_identity_tokens_grant ON forum_identity_tokens(client_id,grant_id)`,
}

func EnsureSchema(c *sql.Conn) error {
	if c == nil {
		return ErrUnavailable
	}
	for _, stmt := range Schema {
		if _, err := c.ExecContext(context.Background(), stmt); err != nil {
			return ErrUnavailable
		}
	}
	return nil
}

func (s *Service) SaveRequest(request *AuthRequest, binding string) (string, error) {
	if !s.configured() {
		return "", ErrUnavailable
	}
	if request == nil {
		return "", ErrInvalidRequest
	}
	r := *request
	r.Binding, r.Lang = binding, normalizedLang(r.Lang)
	if !s.validRequest(&r) {
		return "", ErrInvalidRequest
	}
	id, err := randomHex("fr_")
	if err != nil {
		return "", ErrUnavailable
	}
	err = s.Run(true, func(c *sql.Conn) error {
		now := s.now()
		ctx := context.Background()
		if _, err := c.ExecContext(ctx, `DELETE FROM forum_identity_requests WHERE client_id=? AND expires_at<=?`, s.profile().clientID, now); err != nil {
			return err
		}
		var count int
		if err := c.QueryRowContext(ctx, `SELECT count(*) FROM forum_identity_requests WHERE client_id=?`, s.profile().clientID).Scan(&count); err != nil {
			return err
		}
		if count >= maxPending {
			return ErrUnavailable
		}
		_, err := c.ExecContext(ctx, `INSERT INTO forum_identity_requests
(id,client_id,redirect_uri,scope,state,challenge,binding,lang,created,expires_at) VALUES(?,?,?,?,?,?,?,?,?,?)`,
			id, s.profile().clientID, r.RedirectURI, r.Scope, r.State, r.Challenge, binding, r.Lang, now, now+RequestTTL)
		return err
	})
	if err != nil {
		return "", ErrUnavailable
	}
	return id, nil
}

func (s *Service) loadRequest(c *sql.Conn, id, binding string, now int64) (*AuthRequest, error) {
	var r AuthRequest
	err := c.QueryRowContext(context.Background(), `SELECT id,client_id,redirect_uri,scope,state,challenge,binding,lang,expires_at
FROM forum_identity_requests WHERE id=? AND client_id=? AND expires_at>?`, id, s.profile().clientID, now).
		Scan(&r.ID, &r.ClientID, &r.RedirectURI, &r.Scope, &r.State, &r.Challenge, &r.Binding, &r.Lang, &r.expiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !s.validRequest(&r) || !equalDigest(binding, r.Binding) {
		return nil, nil
	}
	return &r, nil
}

func (s *Service) LoadRequest(id, binding string) (*AuthRequest, error) {
	if !s.configured() {
		return nil, ErrUnavailable
	}
	if !ValidRequestID(id) || !digestRE.MatchString(binding) {
		return nil, nil
	}
	var r *AuthRequest
	err := s.Run(false, func(c *sql.Conn) error {
		var err error
		r, err = s.loadRequest(c, id, binding, s.now())
		return err
	})
	if err != nil {
		return nil, ErrUnavailable
	}
	return r, nil
}

func (s *Service) errorRedirect(state string) string {
	return s.profile().redirectURI + "?" + url.Values{"error": {ErrAccessDenied.Code}, "state": {state}}.Encode()
}

// Decide consumes only a pending request bound to this browser, and binds the
// resulting grant to the final authenticated main-site browser session.
func (s *Service) Decide(id, binding, uid, parentSessionHash string, allow bool) (string, error) {
	if !s.configured() {
		return "", ErrUnavailable
	}
	if !ValidRequestID(id) || !digestRE.MatchString(binding) || uid == "" || !validText(uid, 256) || !digestRE.MatchString(parentSessionHash) {
		return "", ErrInvalidRequest
	}
	var destination string
	err := s.Run(true, func(c *sql.Conn) error {
		now := s.now()
		r, err := s.loadRequest(c, id, binding, now)
		if err != nil || r == nil {
			return err
		}
		res, err := c.ExecContext(context.Background(), `DELETE FROM forum_identity_requests WHERE id=? AND client_id=? AND binding=?`, id, s.profile().clientID, r.Binding)
		if err != nil {
			return err
		}
		count, err := res.RowsAffected()
		if err != nil || count != 1 {
			return err
		}
		if !allow {
			destination = s.errorRedirect(r.State)
			return nil
		}
		principal, err := s.Validate(c, uid, parentSessionHash)
		if err != nil {
			return err
		}
		now = s.now()
		if r.expiresAt <= now {
			return nil
		}
		if !s.validPrincipal(principal, uid, now) {
			destination = s.errorRedirect(r.State)
			return nil
		}
		grant, err := randomHex("fg_")
		if err != nil {
			return err
		}
		expires := min(now+AccessTTL, principal.ExpiresAt)
		lang := r.Lang
		if principal.Lang != "" {
			lang = normalizedLang(principal.Lang)
		}
		if _, err := c.ExecContext(context.Background(), `INSERT INTO forum_identity_grants
(id,client_id,uid,session_hash,stamp,scope,lang,created,expires_at,revoked) VALUES(?,?,?,?,?,?,?,?,?,0)`,
			grant, s.profile().clientID, uid, parentSessionHash, principal.CredentialStamp, Scope, lang, now, expires); err != nil {
			return err
		}
		code, err := randomToken("owf_ac_")
		if err != nil {
			return err
		}
		if _, err := c.ExecContext(context.Background(), `INSERT INTO forum_identity_codes
(digest,client_id,grant_id,redirect_uri,challenge,state,expires_at,used) VALUES(?,?,?,?,?,?,?,0)`,
			Digest(code), s.profile().clientID, grant, r.RedirectURI, r.Challenge, r.State, min(now+CodeTTL, expires)); err != nil {
			return err
		}
		destination = r.RedirectURI + "?" + url.Values{"code": {code}, "state": {r.State}}.Encode()
		return nil
	})
	if err != nil {
		return "", ErrUnavailable
	}
	return destination, nil
}

type grantRow struct {
	id, uid, sessionHash, stamp, lang string
	expires                           int64
}

func (s *Service) revokeGrant(c *sql.Conn, id string) error {
	if _, err := c.ExecContext(context.Background(), `UPDATE forum_identity_grants SET revoked=1 WHERE id=? AND client_id=?`, id, s.profile().clientID); err != nil {
		return err
	}
	_, err := c.ExecContext(context.Background(), `DELETE FROM forum_identity_tokens WHERE grant_id=? AND client_id=?`, id, s.profile().clientID)
	return err
}

func (s *Service) liveGrant(c *sql.Conn, id string, now int64) (*grantRow, *Principal, *Error, error) {
	var g grantRow
	var scope string
	var revoked int
	err := c.QueryRowContext(context.Background(), `SELECT id,uid,session_hash,stamp,scope,lang,expires_at,revoked
FROM forum_identity_grants WHERE id=? AND client_id=?`, id, s.profile().clientID).
		Scan(&g.id, &g.uid, &g.sessionHash, &g.stamp, &scope, &g.lang, &g.expires, &revoked)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil, ErrInvalidToken, nil
	}
	if err != nil {
		return nil, nil, nil, err
	}
	if revoked != 0 || g.expires <= now || scope != Scope || !digestRE.MatchString(g.sessionHash) {
		return nil, nil, ErrInvalidToken, nil
	}
	principal, err := s.Validate(c, g.uid, g.sessionHash)
	if err != nil {
		return nil, nil, nil, err
	}
	if !s.validPrincipal(principal, g.uid, s.now()) || g.expires <= s.now() || !equalDigest(g.stamp, principal.CredentialStamp) {
		return nil, nil, ErrInvalidToken, s.revokeGrant(c, g.id)
	}
	return &g, principal, nil, nil
}

func (s *Service) Token(form url.Values) (*TokenResponse, *Error) {
	if !exactForm(form, []string{"client_id", "client_secret", "grant_type", "code", "redirect_uri", "code_verifier"}, nil) {
		return nil, ErrInvalidRequest
	}
	if refusal := s.authenticate(form.Get("client_id"), form.Get("client_secret")); refusal != nil {
		return nil, refusal
	}
	if form.Get("grant_type") != "authorization_code" || !codeRE.MatchString(form.Get("code")) || !verifierRE.MatchString(form.Get("code_verifier")) {
		return nil, ErrInvalidRequest
	}
	if form.Get("redirect_uri") != s.profile().redirectURI {
		return nil, ErrInvalidGrant
	}
	var out *TokenResponse
	refusal := ErrInvalidGrant
	err := s.Run(true, func(c *sql.Conn) error {
		now := s.now()
		ctx := context.Background()
		var grant, redirect, wantChallenge string
		var expires int64
		var used int
		digest := Digest(form.Get("code"))
		err := c.QueryRowContext(ctx, `SELECT grant_id,redirect_uri,challenge,expires_at,used FROM forum_identity_codes WHERE digest=? AND client_id=?`, digest, s.profile().clientID).
			Scan(&grant, &redirect, &wantChallenge, &expires, &used)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if used != 0 {
			return s.revokeGrant(c, grant)
		}
		res, err := c.ExecContext(ctx, `UPDATE forum_identity_codes SET used=1 WHERE digest=? AND client_id=? AND used=0`, digest, s.profile().clientID)
		if err != nil {
			return err
		}
		count, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if count != 1 || expires <= now || redirect != s.profile().redirectURI || !equalDigest(challenge(form.Get("code_verifier")), wantChallenge) {
			return s.revokeGrant(c, grant)
		}
		g, _, invalid, err := s.liveGrant(c, grant, now)
		if err != nil || invalid != nil {
			return err
		}
		now = s.now()
		if expires <= now || g.expires <= now {
			return s.revokeGrant(c, grant)
		}
		token, err := randomToken("owf_at_")
		if err != nil {
			return err
		}
		if _, err := c.ExecContext(ctx, `INSERT INTO forum_identity_tokens(digest,client_id,grant_id,expires_at,created) VALUES(?,?,?,?,?)`,
			Digest(token), s.profile().clientID, g.id, g.expires, now); err != nil {
			return err
		}
		out = &TokenResponse{AccessToken: token, TokenType: "Bearer", ExpiresIn: g.expires - now, Scope: Scope}
		refusal = nil
		return nil
	})
	if err != nil {
		return nil, ErrUnavailable
	}
	return out, refusal
}

// Identity always verifies the original main-site browser session and current
// account through the adapter. There is no local positive cache or fallback.
func (s *Service) Identity(client, secret, token string) (*IdentityResponse, *Error) {
	if refusal := s.authenticate(client, secret); refusal != nil {
		return nil, refusal
	}
	if !accessRE.MatchString(token) {
		return nil, ErrInvalidToken
	}
	var out *IdentityResponse
	refusal := ErrInvalidToken
	err := s.Run(true, func(c *sql.Conn) error {
		now := s.now()
		var grant string
		var expires int64
		err := c.QueryRowContext(context.Background(), `SELECT grant_id,expires_at FROM forum_identity_tokens WHERE digest=? AND client_id=?`, Digest(token), s.profile().clientID).Scan(&grant, &expires)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if expires <= now {
			return nil
		}
		g, p, invalid, err := s.liveGrant(c, grant, now)
		if err != nil || invalid != nil {
			return err
		}
		out = &IdentityResponse{Issuer: s.profile().issuer, Subject: g.uid, DisplayName: p.Name, Lang: normalizedLang(g.lang),
			Verified: true, Active: true, ForumAdmin: s.Profile == AdminProfile && p.Administrator, ExpiresAt: min(expires, g.expires, p.ExpiresAt),
			SID: s.opaqueRef("session-v1", g.uid, g.sessionHash), AuthVersion: s.opaqueRef("credential-v1", g.uid, p.CredentialStamp),
			Roles: []string{}, Restricted: "none"}
		if s.Claims != nil {
			roles, restricted := s.Claims(c, g.uid)
			if roles != nil {
				out.Roles = roles
			}
			if restricted == "muted" || restricted == "banned" {
				out.Restricted = restricted
			}
		}
		refusal = nil
		return nil
	})
	if err != nil {
		return nil, ErrUnavailable
	}
	return out, refusal
}

// Revoke is idempotent and can affect only this client's grant. It never
// deletes a main-site session or changes another application's grant.
func (s *Service) Revoke(client, secret, token string) *Error {
	if refusal := s.authenticate(client, secret); refusal != nil {
		return refusal
	}
	if !accessRE.MatchString(token) {
		return nil
	}
	err := s.Run(true, func(c *sql.Conn) error {
		var id string
		err := c.QueryRowContext(context.Background(), `SELECT grant_id FROM forum_identity_tokens WHERE digest=? AND client_id=?`, Digest(token), s.profile().clientID).Scan(&id)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		return s.revokeGrant(c, id)
	})
	if err != nil {
		return ErrUnavailable
	}
	return nil
}

// RevokeParent is an internal main-site logout operation. Its durable write
// must succeed before the caller claims logout success or deletes the parent
// session from an expirable backend. A Valkey outage/recovery must never revive
// the forum grants of a parent that has already signed out.
func (s *Service) RevokeParent(parentSessionHash string) error {
	if !s.configured() {
		return ErrUnavailable
	}
	if !digestRE.MatchString(parentSessionHash) {
		return ErrInvalidRequest
	}
	err := s.Run(true, func(c *sql.Conn) error {
		ctx := context.Background()
		if _, err := c.ExecContext(ctx, `UPDATE forum_identity_grants SET revoked=1 WHERE client_id=? AND session_hash=?`, s.profile().clientID, parentSessionHash); err != nil {
			return err
		}
		_, err := c.ExecContext(ctx, `DELETE FROM forum_identity_tokens WHERE client_id=? AND grant_id IN
(SELECT id FROM forum_identity_grants WHERE client_id=? AND session_hash=?)`, s.profile().clientID, s.profile().clientID, parentSessionHash)
		return err
	})
	if err != nil {
		return ErrUnavailable
	}
	return nil
}

// RevokeSubject supports an explicit revoke-all-application-grants action by a
// trusted account-management adapter. It never revokes desktop or main-site
// sessions, and must not be exposed with a request-supplied arbitrary subject.
func (s *Service) RevokeSubject(uid string) error {
	if !s.configured() {
		return ErrUnavailable
	}
	if uid == "" || !validText(uid, 256) {
		return ErrInvalidRequest
	}
	err := s.Run(true, func(c *sql.Conn) error {
		ctx := context.Background()
		if _, err := c.ExecContext(ctx, `UPDATE forum_identity_grants SET revoked=1 WHERE client_id=? AND uid=?`, s.profile().clientID, uid); err != nil {
			return err
		}
		_, err := c.ExecContext(ctx, `DELETE FROM forum_identity_tokens WHERE client_id=? AND grant_id IN
(SELECT id FROM forum_identity_grants WHERE client_id=? AND uid=?)`, s.profile().clientID, s.profile().clientID, uid)
		return err
	})
	if err != nil {
		return ErrUnavailable
	}
	return nil
}
