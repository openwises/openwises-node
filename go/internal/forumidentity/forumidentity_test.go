package forumidentity

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	_ "openwises/platform/internal/storage"
)

const testVerifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"

type fixture struct {
	t       *testing.T
	db      *sql.DB
	s       *Service
	mu      sync.Mutex
	now     int64
	parent  Principal
	parents map[string]bool
	err     error
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+filepath.Join(t.TempDir(), "forum-identity.db")+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(4)
	t.Cleanup(func() { _ = db.Close() })
	f := &fixture{t: t, db: db, now: 1700000000, parents: map[string]bool{Digest("main-browser-session-one"): true}}
	f.parent = Principal{ID: "customer-opaque-id", Email: "private-mail@example.invalid", Name: "Public forum name", CredentialStamp: Digest("private-credential-stamp"),
		Verified: true, Customer: true, ExpiresAt: f.now + 1800}
	f.s = &Service{Run: f.run, Secret: strings.Repeat("synthetic-client-secret-", 3), Now: func() int64 { f.mu.Lock(); defer f.mu.Unlock(); return f.now },
		Validate: func(_ *sql.Conn, uid, sid string) (*Principal, error) {
			f.mu.Lock()
			defer f.mu.Unlock()
			if f.err != nil {
				return nil, f.err
			}
			if uid != f.parent.ID || !f.parents[sid] {
				return nil, nil
			}
			p := f.parent
			return &p, nil
		}}
	if err := f.run(true, EnsureSchema); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE desktop_grants(id TEXT PRIMARY KEY); INSERT INTO desktop_grants(id) VALUES('untouched-desktop-grant')`); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *fixture) run(write bool, op func(*sql.Conn) error) error {
	c, err := f.db.Conn(context.Background())
	if err != nil {
		return err
	}
	defer c.Close()
	begin := "BEGIN"
	if write {
		begin = "BEGIN IMMEDIATE"
	}
	if _, err := c.ExecContext(context.Background(), begin); err != nil {
		return err
	}
	defer c.ExecContext(context.Background(), "ROLLBACK")
	if err := op(c); err != nil {
		return err
	}
	_, err = c.ExecContext(context.Background(), "COMMIT")
	return err
}

func authorizeQuery() url.Values {
	return url.Values{"response_type": {"code"}, "client_id": {ClientID}, "redirect_uri": {RedirectURI}, "scope": {Scope},
		"state": {"synthetic-browser-state-0123456789"}, "code_challenge": {challenge(testVerifier)}, "code_challenge_method": {"S256"}, "lang": {"en"}}
}

func profileAuthorizeQuery(profile Profile) url.Values {
	q := authorizeQuery()
	cfg, _ := profileFor(profile)
	q.Set("client_id", cfg.clientID)
	q.Set("redirect_uri", cfg.redirectURI)
	return q
}

func newAdminFixture(t *testing.T) *fixture {
	f := newFixture(t)
	f.s.Profile = AdminProfile
	f.s.Secret = strings.Repeat("synthetic-admin-client-secret-", 3)
	f.parent.Customer = false
	f.parent.Administrator = true
	return f
}

func (f *fixture) pending() (string, string) {
	f.t.Helper()
	r, refusal := ParseAuthorizeFor(f.s.Profile, profileAuthorizeQuery(f.s.Profile))
	if refusal != nil {
		f.t.Fatal(refusal)
	}
	binding := Digest("separate-main-host-pending-cookie")
	id, err := f.s.SaveRequest(r, binding)
	if err != nil {
		f.t.Fatal(err)
	}
	return id, binding
}

func (f *fixture) codeFor(sid string) string {
	f.t.Helper()
	id, binding := f.pending()
	destination, err := f.s.Decide(id, binding, f.parent.ID, sid, true)
	if err != nil {
		f.t.Fatal(err)
	}
	u, err := url.Parse(destination)
	if err != nil || u.Scheme+"://"+u.Host+u.Path != f.s.profile().redirectURI || u.Query().Get("state") != authorizeQuery().Get("state") || u.Query().Get("code") == "" {
		f.t.Fatal("authorization did not return a bound code and state")
	}
	return u.Query().Get("code")
}

func (f *fixture) code() string { return f.codeFor(Digest("main-browser-session-one")) }

func (f *fixture) tokenForm(code string) url.Values {
	return url.Values{"client_id": {f.s.profile().clientID}, "client_secret": {f.s.Secret}, "grant_type": {"authorization_code"}, "code": {code},
		"redirect_uri": {f.s.profile().redirectURI}, "code_verifier": {testVerifier}}
}

func (f *fixture) access() string {
	f.t.Helper()
	tok, refusal := f.s.Token(f.tokenForm(f.code()))
	if refusal != nil || tok == nil || tok.Scope != Scope || tok.TokenType != "Bearer" || tok.ExpiresIn != 1800 {
		f.t.Fatalf("exchange failed or exceeded parent expiry: %v", refusal)
	}
	return tok.AccessToken
}

func (f *fixture) assertDesktopUntouched() {
	f.t.Helper()
	var n int
	if err := f.db.QueryRow(`SELECT count(*) FROM desktop_grants WHERE id='untouched-desktop-grant'`).Scan(&n); err != nil || n != 1 {
		f.t.Fatal("forum identity changed another client's data")
	}
}

func TestAuthorizeExactProtocol(t *testing.T) {
	r, refusal := ParseAuthorize(authorizeQuery())
	if refusal != nil || r.ClientID != ClientID || r.RedirectURI != RedirectURI || r.Scope != Scope || r.Lang != "en" {
		t.Fatal("valid dedicated forum request refused")
	}
	if challenge(testVerifier) != "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM" {
		t.Fatal("S256 vector mismatch")
	}
	for _, change := range []struct{ key, value string }{
		{"client_id", "openwises-desktop-app"}, {"scope", "identity:read workspaces:read"}, {"scope", "openid"},
		{"redirect_uri", RedirectURI + "/"}, {"redirect_uri", "https://forum.openwises.com:443/auth/callback"},
		{"redirect_uri", "https://evil.invalid/auth/callback"}, {"redirect_uri", RedirectURI + "?x=1"},
		{"code_challenge_method", "plain"}, {"state", "short"}, {"response_type", "token"}, {"lang", "other"},
		{"redirect", RedirectURI}, {"nonce", "ignored-value"},
	} {
		q := authorizeQuery()
		q.Set(change.key, change.value)
		if _, err := ParseAuthorize(q); err == nil {
			t.Fatalf("accepted invalid %s", change.key)
		}
	}
	for key := range authorizeQuery() {
		q := authorizeQuery()
		q.Add(key, q.Get(key))
		if _, err := ParseAuthorize(q); err == nil {
			t.Fatalf("accepted repeated %s", key)
		}
	}
}

func TestPendingBrowserBindingAndSingleDecision(t *testing.T) {
	f := newFixture(t)
	id, binding := f.pending()
	if !ValidRequestID(id) {
		t.Fatal("invalid random request ID")
	}
	if r, err := f.s.LoadRequest(id, Digest("other-browser")); err != nil || r != nil {
		t.Fatal("another browser loaded the pending request")
	}
	if dest, err := f.s.Decide(id, Digest("other-browser"), f.parent.ID, Digest("main-browser-session-one"), true); err != nil || dest != "" {
		t.Fatal("another browser consumed the pending request")
	}
	if r, err := f.s.LoadRequest(id, binding); err != nil || r == nil {
		t.Fatal("wrong browser invalidated the valid continuation")
	}
	dest, err := f.s.Decide(id, binding, f.parent.ID, Digest("main-browser-session-one"), true)
	if err != nil || dest == "" {
		t.Fatal("valid decision failed")
	}
	if dest, err := f.s.Decide(id, binding, f.parent.ID, Digest("main-browser-session-one"), true); err != nil || dest != "" {
		t.Fatal("pending request decided twice")
	}
	if r, err := f.s.LoadRequest(id, binding); err != nil || r != nil {
		t.Fatal("consumed request remained live")
	}
	for _, value := range []string{"", "fr_short", "fr_" + strings.Repeat("a", 31), id + "?x=1"} {
		if r, err := f.s.LoadRequest(value, binding); err != nil || r != nil {
			t.Fatal("invalid request ID accepted")
		}
	}
}

func TestDeniedAndExpiredPendingIssueNoGrant(t *testing.T) {
	for _, expired := range []bool{false, true} {
		f := newFixture(t)
		id, binding := f.pending()
		if expired {
			f.now += RequestTTL
		}
		dest, err := f.s.Decide(id, binding, f.parent.ID, Digest("main-browser-session-one"), false)
		if err != nil {
			t.Fatal(err)
		}
		if expired && dest != "" {
			t.Fatal("expired request produced redirect")
		}
		if !expired {
			u, _ := url.Parse(dest)
			if u.Query().Get("error") != "access_denied" || u.Query().Get("state") != authorizeQuery().Get("state") {
				t.Fatal("deny response lost fixed callback/state")
			}
		}
		var n int
		if err := f.db.QueryRow(`SELECT count(*) FROM forum_identity_grants`).Scan(&n); err != nil || n != 0 {
			t.Fatal("denied or expired request issued grant")
		}
	}
}

func TestIdentityMinimalOpaqueAndPrivateAtRest(t *testing.T) {
	f := newFixture(t)
	code := f.code()
	resp, refusal := f.s.Token(f.tokenForm(code))
	if refusal != nil {
		t.Fatal(refusal)
	}
	token := resp.AccessToken
	p, refusal := f.s.Identity(ClientID, f.s.Secret, token)
	if refusal != nil || p.Subject != f.parent.ID || p.Issuer != Issuer || p.DisplayName != f.parent.Name || p.Lang != "en" || !p.Active || !p.Verified || p.ExpiresAt != f.parent.ExpiresAt {
		t.Fatal("identity was not the validated minimal customer profile")
	}
	if !digestRE.MatchString(p.SID) || !digestRE.MatchString(p.AuthVersion) || p.SID == Digest("main-browser-session-one") || p.AuthVersion == f.parent.CredentialStamp {
		t.Fatal("raw session or credential digest exposed")
	}
	raw, _ := json.Marshal(p)
	for _, private := range []string{f.parent.Email, f.s.Secret, f.parent.CredentialStamp, Digest("main-browser-session-one"), "email"} {
		if strings.Contains(string(raw), private) {
			t.Fatal("identity exposed private email, credential or session metadata")
		}
	}
	var codeDigest, tokenDigest, storedClient string
	if err := f.db.QueryRow(`SELECT digest,client_id FROM forum_identity_codes`).Scan(&codeDigest, &storedClient); err != nil || codeDigest != Digest(code) || storedClient != ClientID {
		t.Fatal("code not stored solely as client-bound digest")
	}
	if err := f.db.QueryRow(`SELECT digest FROM forum_identity_tokens`).Scan(&tokenDigest); err != nil || tokenDigest != Digest(token) {
		t.Fatal("token not stored solely as digest")
	}
	f.parent.Name = ""
	p, refusal = f.s.Identity(ClientID, f.s.Secret, token)
	if refusal != nil || p.DisplayName != "" {
		t.Fatal("empty public name fell back to private email")
	}
	f.assertDesktopUntouched()
}

func TestClientAuthenticationAndStrictTokenForms(t *testing.T) {
	f := newFixture(t)
	code := f.code()
	base := f.tokenForm(code)
	for _, key := range []string{"client_id", "client_secret", "scope", "query", "grant_type", "redirect_uri", "code_verifier"} {
		q := f.tokenForm(code)
		switch key {
		case "client_id":
			q.Set(key, "openwises-desktop-app")
		case "client_secret":
			q.Set(key, "wrong-client-secret")
		case "grant_type":
			q.Set(key, "refresh_token")
		case "redirect_uri":
			q.Set(key, RedirectURI+"/")
		case "code_verifier":
			q.Set(key, "short")
		default:
			q.Set(key, "unexpected")
		}
		if resp, refusal := f.s.Token(q); refusal == nil || resp != nil {
			t.Fatalf("invalid token %s accepted", key)
		}
	}
	for key := range base {
		q := f.tokenForm(code)
		q.Add(key, q.Get(key))
		if resp, refusal := f.s.Token(q); refusal != ErrInvalidRequest || resp != nil {
			t.Fatalf("duplicate token %s accepted", key)
		}
	}
	resp, refusal := f.s.Token(base)
	if refusal != nil || resp == nil {
		t.Fatal("pre-validation failures consumed the legitimate code")
	}
	for _, creds := range [][2]string{{"other", f.s.Secret}, {ClientID, "wrong"}} {
		if p, refusal := f.s.Identity(creds[0], creds[1], resp.AccessToken); refusal != ErrInvalidClient || p != nil {
			t.Fatal("identity did not authenticate the dedicated client")
		}
		if refusal := f.s.Revoke(creds[0], creds[1], resp.AccessToken); refusal != ErrInvalidClient {
			t.Fatal("revoke accepted foreign client")
		}
	}
	if _, refusal := f.s.Identity(ClientID, f.s.Secret, resp.AccessToken); refusal != nil {
		t.Fatal("wrong client revoked another client's token")
	}
}

func TestCodePKCEExpiryAndReplay(t *testing.T) {
	for _, kind := range []string{"pkce", "expiry", "replay"} {
		t.Run(kind, func(t *testing.T) {
			f := newFixture(t)
			code := f.code()
			form := f.tokenForm(code)
			var issued string
			if kind == "pkce" {
				form.Set("code_verifier", strings.Repeat("x", 43))
			}
			if kind == "expiry" {
				f.now += CodeTTL
			}
			if kind == "replay" {
				out, refusal := f.s.Token(form)
				if refusal != nil {
					t.Fatal(refusal)
				}
				issued = out.AccessToken
			}
			if out, refusal := f.s.Token(form); refusal != ErrInvalidGrant || out != nil {
				t.Fatal("expired, wrong-PKCE or reused code accepted")
			}
			if issued != "" {
				if p, refusal := f.s.Identity(ClientID, f.s.Secret, issued); refusal != ErrInvalidToken || p != nil {
					t.Fatal("code replay did not revoke its token family")
				}
			}
			if out, refusal := f.s.Token(f.tokenForm(code)); refusal != ErrInvalidGrant || out != nil {
				t.Fatal("consumed invalid code became usable")
			}
		})
	}
}

func TestConcurrentCodeExchangeOneWinnerThenReplayRevocation(t *testing.T) {
	f := newFixture(t)
	code := f.code()
	start := make(chan struct{})
	type result struct {
		token   *TokenResponse
		refusal *Error
	}
	out := make(chan result, 2)
	for i := 0; i < 2; i++ {
		go func() { <-start; r, e := f.s.Token(f.tokenForm(code)); out <- result{r, e} }()
	}
	close(start)
	succeeded, refused := 0, 0
	var token string
	for i := 0; i < 2; i++ {
		r := <-out
		if r.refusal == nil && r.token != nil {
			succeeded++
			token = r.token.AccessToken
		} else if r.refusal == ErrInvalidGrant && r.token == nil {
			refused++
		} else {
			t.Fatal("unexpected concurrent exchange result")
		}
	}
	if succeeded != 1 || refused != 1 {
		t.Fatal("authorization code did not have exactly one winner")
	}
	if _, e := f.s.Identity(ClientID, f.s.Secret, token); e != ErrInvalidToken {
		t.Fatal("concurrent replay did not close the winning token family")
	}
}

func TestEveryIdentityRechecksMainSessionAndAccount(t *testing.T) {
	for _, condition := range []string{"logout", "parent-expiry", "unverified", "disabled", "wrong-role", "credential-change", "foreign-uid"} {
		t.Run(condition, func(t *testing.T) {
			f := newFixture(t)
			token := f.access()
			original := f.parent
			switch condition {
			case "logout":
				f.parents[Digest("main-browser-session-one")] = false
			case "parent-expiry":
				f.parent.ExpiresAt = f.now
			case "unverified":
				f.parent.Verified = false
			case "disabled":
				f.parent.Disabled = true
			case "wrong-role":
				f.parent.Customer = false
			case "credential-change":
				f.parent.CredentialStamp = Digest("updated-credential")
			case "foreign-uid":
				f.parent.ID = "another-customer"
			}
			if p, e := f.s.Identity(ClientID, f.s.Secret, token); e != ErrInvalidToken || p != nil {
				t.Fatal("stale main identity remained accepted")
			}
			f.parent = original
			f.parents[Digest("main-browser-session-one")] = true
			if p, e := f.s.Identity(ClientID, f.s.Secret, token); e != ErrInvalidToken || p != nil {
				t.Fatal("revoked identity resurrected after state restoration")
			}
			f.assertDesktopUntouched()
		})
	}
}

func TestTokenExpiryAndOpaqueReferencesAcrossSessions(t *testing.T) {
	f := newFixture(t)
	token := f.access()
	first, e := f.s.Identity(ClientID, f.s.Secret, token)
	if e != nil {
		t.Fatal(e)
	}
	secondSID := Digest("another-live-main-session")
	f.parents[secondSID] = true
	out, e := f.s.Token(f.tokenForm(f.codeFor(secondSID)))
	if e != nil {
		t.Fatal(e)
	}
	second, e := f.s.Identity(ClientID, f.s.Secret, out.AccessToken)
	if e != nil {
		t.Fatal(e)
	}
	if first.AuthVersion != second.AuthVersion || first.SID == second.SID {
		t.Fatal("opaque references failed account-version/session separation")
	}
	f.now = f.parent.ExpiresAt
	if p, e := f.s.Identity(ClientID, f.s.Secret, token); e != ErrInvalidToken || p != nil {
		t.Fatal("expired token was accepted")
	}
}

func TestExplicitRevokeOnlyThisGrant(t *testing.T) {
	f := newFixture(t)
	first := f.access()
	second := f.access()
	if e := f.s.Revoke(ClientID, f.s.Secret, first); e != nil {
		t.Fatal(e)
	}
	if p, e := f.s.Identity(ClientID, f.s.Secret, first); e != ErrInvalidToken || p != nil {
		t.Fatal("revoked grant still valid")
	}
	if _, e := f.s.Identity(ClientID, f.s.Secret, second); e != nil {
		t.Fatal("revoke affected a different forum grant")
	}
	if e := f.s.Revoke(ClientID, f.s.Secret, first); e != nil {
		t.Fatal("revoke is not idempotent")
	}
	f.assertDesktopUntouched()
}

func TestDurableParentLogoutDoesNotReviveAfterCacheRecovery(t *testing.T) {
	f := newFixture(t)
	first := f.access()
	secondParent := Digest("separate-main-device")
	f.parents[secondParent] = true
	second, e := f.s.Token(f.tokenForm(f.codeFor(secondParent)))
	if e != nil {
		t.Fatal(e)
	}
	if e := f.s.RevokeParent(Digest("main-browser-session-one")); e != nil {
		t.Fatal(e)
	}
	// Simulate deletion failing in the expirable session backend: the old
	// parent is still returned as live after cache recovery.
	if !f.parents[Digest("main-browser-session-one")] {
		t.Fatal("fixture parent was unexpectedly deleted")
	}
	if p, e := f.s.Identity(ClientID, f.s.Secret, first); e != ErrInvalidToken || p != nil {
		t.Fatal("cache recovery resurrected a durably logged-out forum grant")
	}
	if _, e := f.s.Identity(ClientID, f.s.Secret, second.AccessToken); e != nil {
		t.Fatal("single-parent logout affected a different browser")
	}
	if e := f.s.RevokeParent(Digest("main-browser-session-one")); e != nil {
		t.Fatal("parent revoke not idempotent")
	}
	if e := f.s.RevokeSubject(f.parent.ID); e != nil {
		t.Fatal(e)
	}
	if _, e := f.s.Identity(ClientID, f.s.Secret, second.AccessToken); e != ErrInvalidToken {
		t.Fatal("subject revoke left a grant live")
	}
	f.assertDesktopUntouched()
}

func TestDurableParentLogoutFailureIsReported(t *testing.T) {
	f := newFixture(t)
	token := f.access()
	real := f.s.Run
	f.s.Run = func(bool, func(*sql.Conn) error) error { return errors.New("private backend failure") }
	if e := f.s.RevokeParent(Digest("main-browser-session-one")); e != ErrUnavailable {
		t.Fatal("durable logout failure reported success")
	}
	f.s.Run = real
	if _, e := f.s.Identity(ClientID, f.s.Secret, token); e != nil {
		t.Fatal("failed transactional revoke partially changed grant")
	}
}

func TestStoreAndValidatorFailuresAreSanitizedAndClosed(t *testing.T) {
	f := newFixture(t)
	token := f.access()
	private := "sql-driver-secret-" + token + f.s.Secret + f.parent.Name
	f.err = errors.New(private)
	if p, e := f.s.Identity(ClientID, f.s.Secret, token); e != ErrUnavailable || p != nil || strings.Contains(e.Error(), private) {
		t.Fatal("validator failure leaked or granted identity")
	}
	f.err = nil
	if _, e := f.s.Identity(ClientID, f.s.Secret, token); e != nil {
		t.Fatal("transient unavailable permanently revoked a healthy grant")
	}
	realRun := f.s.Run
	f.s.Run = func(bool, func(*sql.Conn) error) error { return errors.New(private) }
	if p, e := f.s.Identity(ClientID, f.s.Secret, token); e != ErrUnavailable || p != nil {
		t.Fatal("SQL failure fell back to local identity")
	}
	if e := f.s.Revoke(ClientID, f.s.Secret, token); e != ErrUnavailable {
		t.Fatal("SQL failure reported revoke success")
	}
	if _, e := f.s.LoadRequest("fr_"+strings.Repeat("a", 32), Digest("binding")); e != ErrUnavailable {
		t.Fatal("SQL error escaped load")
	}
	f.s.Run = realRun
}

func TestCommitUncertainNeverReturnsCodeOrToken(t *testing.T) {
	f := newFixture(t)
	id, binding := f.pending()
	real := f.s.Run
	f.s.Run = func(w bool, op func(*sql.Conn) error) error {
		if e := real(w, op); e != nil {
			return e
		}
		return errors.New("synthetic uncertainty with private context")
	}
	if dest, e := f.s.Decide(id, binding, f.parent.ID, Digest("main-browser-session-one"), true); e != ErrUnavailable || dest != "" {
		t.Fatal("uncertain commit exposed a redirect code")
	}
	f.s.Run = real
	code := f.code()
	f.s.Run = func(w bool, op func(*sql.Conn) error) error {
		if e := real(w, op); e != nil {
			return e
		}
		return errors.New("synthetic post-commit uncertainty")
	}
	if token, e := f.s.Token(f.tokenForm(code)); e != ErrUnavailable || token != nil {
		t.Fatal("uncertain commit exposed bearer token")
	}
}

func TestExpiryCheckedAfterQueueAndValidator(t *testing.T) {
	f := newFixture(t)
	code := f.code()
	real := f.s.Run
	f.s.Run = func(w bool, op func(*sql.Conn) error) error { f.now += CodeTTL; return real(w, op) }
	if token, e := f.s.Token(f.tokenForm(code)); e != ErrInvalidGrant || token != nil {
		t.Fatal("queued expired code accepted")
	}
	f = newFixture(t)
	token := f.access()
	validator := f.s.Validate
	f.s.Validate = func(c *sql.Conn, u, sid string) (*Principal, error) {
		p, e := validator(c, u, sid)
		f.now = f.parent.ExpiresAt
		return p, e
	}
	if p, e := f.s.Identity(ClientID, f.s.Secret, token); e != ErrInvalidToken || p != nil {
		t.Fatal("parent expired during validation was accepted")
	}
	f = newFixture(t)
	id, binding := f.pending()
	f.parent.ExpiresAt = f.now + AccessTTL
	validator = f.s.Validate
	f.s.Validate = func(c *sql.Conn, u, sid string) (*Principal, error) {
		p, e := validator(c, u, sid)
		f.now += RequestTTL
		return p, e
	}
	if destination, e := f.s.Decide(id, binding, f.parent.ID, Digest("main-browser-session-one"), true); e != nil || destination != "" {
		t.Fatal("request expired during validation issued a code")
	}
	var count int
	if e := f.db.QueryRow(`SELECT count(*) FROM forum_identity_grants`).Scan(&count); e != nil || count != 0 {
		t.Fatal("request expired during validation persisted a grant")
	}
}

func TestWrongClientNeverTouchesStorage(t *testing.T) {
	f := newFixture(t)
	code, token := f.code(), f.access()
	f.s.Run = func(bool, func(*sql.Conn) error) error {
		t.Fatal("unauthenticated client reached identity storage")
		return ErrUnavailable
	}
	for _, credentials := range [][2]string{{"foreign-client", f.s.Secret}, {ClientID, "wrong-secret"}} {
		form := f.tokenForm(code)
		form.Set("client_id", credentials[0])
		form.Set("client_secret", credentials[1])
		if out, e := f.s.Token(form); e != ErrInvalidClient || out != nil {
			t.Fatal("unauthenticated client exchanged code")
		}
		if out, e := f.s.Identity(credentials[0], credentials[1], token); e != ErrInvalidClient || out != nil {
			t.Fatal("unauthenticated client queried identity")
		}
		if e := f.s.Revoke(credentials[0], credentials[1], token); e != ErrInvalidClient {
			t.Fatal("unauthenticated client revoked identity")
		}
	}
}

func TestForeignStoredClientAndDefaultDisabled(t *testing.T) {
	f := newFixture(t)
	token := f.access()
	if _, err := f.db.Exec(`UPDATE forum_identity_tokens SET client_id='foreign-app' WHERE digest=?`, Digest(token)); err != nil {
		t.Fatal(err)
	}
	if p, e := f.s.Identity(ClientID, f.s.Secret, token); e != ErrInvalidToken || p != nil {
		t.Fatal("foreign stored token accepted")
	}
	if e := f.s.Revoke(ClientID, f.s.Secret, token); e != nil {
		t.Fatal(e)
	}
	var revoked int
	if err := f.db.QueryRow(`SELECT revoked FROM forum_identity_grants`).Scan(&revoked); err != nil || revoked != 0 {
		t.Fatal("foreign stored client affected grant")
	}
	for _, secret := range []string{"", "short", strings.Repeat(" ", 40)} {
		f.s.Secret = secret
		if p, e := f.s.Identity(ClientID, secret, token); e != ErrUnavailable || p != nil {
			t.Fatal("unconfigured client enabled identity")
		}
	}
	var nilService *Service
	if p, e := nilService.Identity(ClientID, "", token); e != ErrUnavailable || p != nil {
		t.Fatal("nil service did not fail closed")
	}
}

func TestAccessLifetimeCannotExceedTwelveHours(t *testing.T) {
	f := newFixture(t)
	f.parent.ExpiresAt = f.now + AccessTTL + 10000
	r, e := f.s.Token(f.tokenForm(f.code()))
	if e != nil || r.ExpiresIn != AccessTTL {
		t.Fatal("token exceeded maximum lifetime")
	}
	identity, e := f.s.Identity(ClientID, f.s.Secret, r.AccessToken)
	if e != nil || identity.ExpiresAt != f.now+AccessTTL {
		t.Fatal("identity exceeded maximum lifetime")
	}
	for _, err := range []*Error{ErrInvalidClient, ErrInvalidRequest, ErrInvalidScope, ErrInvalidGrant, ErrInvalidToken, ErrAccessDenied, ErrUnavailable} {
		if err.Text("en") == "" || err.Text("zh") == "" || strings.Contains(fmt.Sprint(err), f.s.Secret) {
			t.Fatal("invalid safe error contract")
		}
	}
}

func TestProfilesHaveFixedAuthorizationTuples(t *testing.T) {
	for _, profile := range []Profile{CustomerProfile, AdminProfile} {
		cfg, _ := profileFor(profile)
		request, refusal := ParseAuthorizeFor(profile, profileAuthorizeQuery(profile))
		if refusal != nil || request.ClientID != cfg.clientID || request.RedirectURI != cfg.redirectURI {
			t.Fatal("profile refused its fixed tuple")
		}
		other := CustomerProfile
		if profile == CustomerProfile {
			other = AdminProfile
		}
		if request, refusal := ParseAuthorizeFor(profile, profileAuthorizeQuery(other)); request != nil || refusal != ErrInvalidClient {
			t.Fatal("request selected a different authority profile")
		}
		for _, field := range []string{"role", "forum_admin", "profile", "issuer"} {
			q := profileAuthorizeQuery(profile)
			q.Set(field, "admin")
			if request, refusal := ParseAuthorizeFor(profile, q); request != nil || refusal != ErrInvalidRequest {
				t.Fatal("request could supply authority metadata")
			}
		}
		q := profileAuthorizeQuery(profile)
		q.Set("redirect_uri", profileAuthorizeQuery(other).Get("redirect_uri"))
		if request, refusal := ParseAuthorizeFor(profile, q); request != nil || refusal != ErrInvalidRequest {
			t.Fatal("callback crossed identity profiles")
		}
	}
	if request, refusal := ParseAuthorizeFor(Profile(255), authorizeQuery()); request != nil || refusal != ErrInvalidRequest {
		t.Fatal("unknown authority profile enabled")
	}
	if request, refusal := ParseAuthorize(profileAuthorizeQuery(AdminProfile)); request != nil || refusal != ErrInvalidClient {
		t.Fatal("legacy customer API accepted administrator authority")
	}
}

func TestProfileIdentityNamespacesAndServerDerivedAuthority(t *testing.T) {
	customer, admin := newFixture(t), newAdminFixture(t)
	// Even a mistaken equal client-secret configuration must not cause equal
	// opaque parent or credential references across the fixed authorities.
	admin.s.Secret = customer.s.Secret
	c, ce := customer.s.Identity(ClientID, customer.s.Secret, customer.access())
	a, ae := admin.s.Identity(AdminClientID, admin.s.Secret, admin.access())
	if ce != nil || ae != nil || c.Subject != a.Subject || c.Subject != customer.parent.ID || c.Issuer != Issuer || a.Issuer != AdminIssuer || c.ForumAdmin || !a.ForumAdmin {
		t.Fatal("fixed issuer/subject namespace or server-derived administrator flag failed")
	}
	if c.SID == a.SID || c.AuthVersion == a.AuthVersion {
		t.Fatal("opaque references crossed fixed profile namespaces")
	}
	for _, f := range []*fixture{customer, admin} {
		wrong, _ := ParseAuthorizeFor(CustomerProfile, authorizeQuery())
		if f.s.Profile == CustomerProfile {
			wrong, _ = ParseAuthorizeFor(AdminProfile, profileAuthorizeQuery(AdminProfile))
		}
		if id, err := f.s.SaveRequest(wrong, Digest("wrong-profile-binding")); id != "" || err != ErrInvalidRequest {
			t.Fatal("pending request crossed a service profile")
		}
	}
}

func TestProfilesKeepEveryStoredRecordClientBound(t *testing.T) {
	customer, admin := newFixture(t), newAdminFixture(t)
	// Production uses separate plane stores. Sharing a synthetic store here
	// proves every query and revocation is still client scoped in depth.
	admin.s.Run = customer.run
	cid, binding := customer.pending()
	if request, err := admin.s.LoadRequest(cid, binding); err != nil || request != nil {
		t.Fatal("administrator loaded a customer pending request")
	}
	if target, err := admin.s.Decide(cid, binding, admin.parent.ID, Digest("main-browser-session-one"), true); err != nil || target != "" {
		t.Fatal("administrator consumed customer pending request")
	}
	if request, err := customer.s.LoadRequest(cid, binding); err != nil || request == nil {
		t.Fatal("cross-profile denial destroyed legitimate pending request")
	}
	cCode, aCode := customer.code(), admin.code()
	if token, err := customer.s.Token(customer.tokenForm(aCode)); err != ErrInvalidGrant || token != nil {
		t.Fatal("customer exchanged administrator code")
	}
	if token, err := admin.s.Token(admin.tokenForm(cCode)); err != ErrInvalidGrant || token != nil {
		t.Fatal("administrator exchanged customer code")
	}
	cToken, ce := customer.s.Token(customer.tokenForm(cCode))
	aToken, ae := admin.s.Token(admin.tokenForm(aCode))
	if ce != nil || ae != nil {
		t.Fatal("cross-profile exchange invalidated legitimate codes")
	}
	if p, err := customer.s.Identity(ClientID, customer.s.Secret, aToken.AccessToken); err != ErrInvalidToken || p != nil {
		t.Fatal("customer consumed administrator token")
	}
	if p, err := admin.s.Identity(AdminClientID, admin.s.Secret, cToken.AccessToken); err != ErrInvalidToken || p != nil {
		t.Fatal("administrator consumed customer token")
	}
	if err := admin.s.Revoke(AdminClientID, admin.s.Secret, cToken.AccessToken); err != nil {
		t.Fatal(err)
	}
	if _, err := customer.s.Identity(ClientID, customer.s.Secret, cToken.AccessToken); err != nil {
		t.Fatal("administrator revoked customer token")
	}
	if err := admin.s.RevokeParent(Digest("main-browser-session-one")); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.s.Identity(AdminClientID, admin.s.Secret, aToken.AccessToken); err != ErrInvalidToken {
		t.Fatal("administrator parent revoke left own grant live")
	}
	if _, err := customer.s.Identity(ClientID, customer.s.Secret, cToken.AccessToken); err != nil {
		t.Fatal("administrator parent revoke crossed client boundary")
	}
	freshAdmin := admin.access()
	if err := customer.s.RevokeSubject(customer.parent.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.s.Identity(AdminClientID, admin.s.Secret, freshAdmin); err != nil {
		t.Fatal("customer subject revoke crossed administrator boundary")
	}
	customer.assertDesktopUntouched()
}

func TestProfilesRejectWrongClientBeforeStorage(t *testing.T) {
	for _, f := range []*fixture{newFixture(t), newAdminFixture(t)} {
		code, token := f.code(), f.access()
		otherClient := AdminClientID
		if f.s.Profile == AdminProfile {
			otherClient = ClientID
		}
		f.s.Run = func(bool, func(*sql.Conn) error) error {
			t.Fatal("another profile's client reached storage")
			return ErrUnavailable
		}
		form := f.tokenForm(code)
		form.Set("client_id", otherClient)
		if out, err := f.s.Token(form); err != ErrInvalidClient || out != nil {
			t.Fatal("foreign client exchanged token")
		}
		if out, err := f.s.Identity(otherClient, f.s.Secret, token); err != ErrInvalidClient || out != nil {
			t.Fatal("foreign client queried identity")
		}
		if err := f.s.Revoke(otherClient, f.s.Secret, token); err != ErrInvalidClient {
			t.Fatal("foreign client revoked grant")
		}
		form = f.tokenForm(code)
		form.Set("client_secret", "wrong-profile-secret")
		if out, err := f.s.Token(form); err != ErrInvalidClient || out != nil {
			t.Fatal("wrong secret exchanged token")
		}
	}
	unknown := newFixture(t)
	unknown.s.Profile = Profile(255)
	unknown.s.Run = func(bool, func(*sql.Conn) error) error {
		t.Fatal("unknown profile reached storage")
		return ErrUnavailable
	}
	if p, err := unknown.s.Identity(ClientID, unknown.s.Secret, "synthetic-token"); err != ErrUnavailable || p != nil {
		t.Fatal("unknown profile activated")
	}
}

func TestAdministratorAuthorityRecheckedAndCannotBeInherited(t *testing.T) {
	for _, condition := range []string{"buyer", "neither-role", "ambiguous-role", "unverified", "disabled", "logout", "credential-change"} {
		t.Run(condition, func(t *testing.T) {
			f := newAdminFixture(t)
			token := f.access()
			original := f.parent
			switch condition {
			case "buyer":
				f.parent.Customer, f.parent.Administrator = true, false
			case "neither-role":
				f.parent.Administrator = false
			case "ambiguous-role":
				f.parent.Customer = true
			case "unverified":
				f.parent.Verified = false
			case "disabled":
				f.parent.Disabled = true
			case "logout":
				f.parents[Digest("main-browser-session-one")] = false
			case "credential-change":
				f.parent.CredentialStamp = Digest("new-administrator-credential")
			}
			if p, err := f.s.Identity(AdminClientID, f.s.Secret, token); err != ErrInvalidToken || p != nil {
				t.Fatal("stale administrator authority accepted")
			}
			f.parent = original
			f.parents[Digest("main-browser-session-one")] = true
			if p, err := f.s.Identity(AdminClientID, f.s.Secret, token); err != ErrInvalidToken || p != nil {
				t.Fatal("administrator authority resurrected from revoked grant")
			}
		})
	}
	for _, adminFlag := range []bool{false, true} {
		f := newFixture(t)
		f.parent.Customer, f.parent.Administrator = false, adminFlag
		id, binding := f.pending()
		destination, err := f.s.Decide(id, binding, f.parent.ID, Digest("main-browser-session-one"), true)
		u, _ := url.Parse(destination)
		if err != nil || u.Query().Get("code") != "" || u.Query().Get("error") != "access_denied" {
			t.Fatal("customer profile inherited administrator authority")
		}
	}
	admin := newAdminFixture(t)
	admin.parent.ExpiresAt = admin.now + 600
	token, err := admin.s.Token(admin.tokenForm(admin.code()))
	if err != nil || token.ExpiresIn != 600 {
		t.Fatal("administrator grant exceeded its short parent session")
	}
	admin.now += 600
	if _, err := admin.s.Identity(AdminClientID, admin.s.Secret, token.AccessToken); err != ErrInvalidToken {
		t.Fatal("expired administrator parent accepted")
	}
}
