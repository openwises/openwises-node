// Package forumidentity implements the fixed first-party forum identity profiles.
// It is deliberately separate from desktop OAuth, node sign-in and their data.
package forumidentity

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	ClientID         = "openwises-forum"
	RedirectURI      = "https://forum.openwises.com/auth/callback"
	Scope            = "identity:read"
	Issuer           = "https://openwises.com"
	AdminClientID    = "openwises-forum-admin"
	AdminRedirectURI = "https://forum.openwises.com/auth/admin/callback"
	AdminIssuer      = "https://dash.openwises.com"
	AuthorizePath    = "/oauth/forum/authorize"
	TokenPath        = "/oauth/forum/token"
	IdentityPath     = "/oauth/forum/identity"
	StatusPath       = IdentityPath
	RevokePath       = "/oauth/forum/revoke"
	RequestTTL       = int64(1800)
	CodeTTL          = int64(60)
	AccessTTL        = int64(12 * 3600)
	maxPending       = 10000
)

// Profile is selected only by the server's identity-plane configuration. The
// zero value preserves the existing customer-only API. Its client, issuer and
// callback are compiled together; no HTTP field can select another profile.
type Profile uint8

const (
	CustomerProfile Profile = iota
	AdminProfile
)

type profileConfig struct {
	clientID, redirectURI, issuer string
}

func profileFor(profile Profile) (profileConfig, bool) {
	switch profile {
	case CustomerProfile:
		return profileConfig{ClientID, RedirectURI, Issuer}, true
	case AdminProfile:
		return profileConfig{AdminClientID, AdminRedirectURI, AdminIssuer}, true
	default:
		return profileConfig{}, false
	}
}

func (s *Service) profile() profileConfig {
	cfg, _ := profileFor(s.Profile)
	return cfg
}

// Runner executes an operation under this service's existing plane guard and
// transaction. A write must commit atomically or roll back every SQL mutation.
type Runner func(write bool, operation func(*sql.Conn) error) error

// Principal is supplied only by the main-site adapter, never by HTTP input.
// CredentialStamp is an internal SHA-256 digest of the current credential;
// parentSessionHash is the existing stored browser-session digest, not a cookie.
// ExpiresAt is min(session absolute expiry, session idle expiry). Validation
// must not renew a session, fall back to remember-me, or use another identity.
type Principal struct {
	ID, Email, Name, Lang, CredentialStamp      string
	Verified, Disabled, Customer, Administrator bool
	ExpiresAt                                   int64
}

type ParentValidator func(c *sql.Conn, uid, parentSessionHash string) (*Principal, error)

type Service struct {
	Profile  Profile
	Run      Runner
	Now      func() int64
	Secret   string
	Validate ParentValidator
	// Claims returns the roles / restricted claims of uid inside the
	// identity transaction (nil = no roles, "none").
	Claims func(c *sql.Conn, uid string) ([]string, string)
}

type Error struct {
	Code   string
	Status int
	Zh, En string
}

func (e *Error) Error() string { return e.Code }
func (e *Error) Text(lang string) string {
	if lang == "en" {
		return e.En
	}
	return e.Zh
}

var (
	ErrInvalidClient  = &Error{"invalid_client", 401, "应用认证失败。", "Application authentication failed."}
	ErrInvalidRequest = &Error{"invalid_request", 400, "登录请求无效。", "The sign-in request is invalid."}
	ErrInvalidScope   = &Error{"invalid_scope", 400, "请求的权限无效。", "The requested scope is invalid."}
	ErrInvalidGrant   = &Error{"invalid_grant", 400, "登录授权已失效，请重新登录。", "The sign-in grant is invalid; sign in again."}
	ErrInvalidToken   = &Error{"invalid_token", 401, "登录已失效，请重新登录。", "Sign-in has expired; sign in again."}
	ErrAccessDenied   = &Error{"access_denied", 403, "无法使用此账号登录论坛。", "This account cannot sign in to the forum."}
	ErrUnavailable    = &Error{"temporarily_unavailable", 503, "身份服务暂时不可用。", "Identity service is temporarily unavailable."}
)

var (
	requestIDRE = regexp.MustCompile(`^fr_[0-9a-f]{32}$`)
	digestRE    = regexp.MustCompile(`^[0-9a-f]{64}$`)
	stateRE     = regexp.MustCompile(`^[A-Za-z0-9._~-]{16,256}$`)
	challengeRE = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
	verifierRE  = regexp.MustCompile(`^[A-Za-z0-9._~-]{43,128}$`)
	codeRE      = regexp.MustCompile(`^owf_ac_[A-Za-z0-9_-]{43}$`)
	accessRE    = regexp.MustCompile(`^owf_at_[A-Za-z0-9_-]{43}$`)
)

type AuthRequest struct {
	ID, ClientID, RedirectURI, Scope, State, Challenge, Binding, Lang string
	expiresAt                                                         int64
}

func ValidRequestID(id string) bool { return requestIDRE.MatchString(id) }

// ParseAuthorize requires one exact client, callback, scope and S256 challenge.
// Unknown/repeated parameters and even equivalent callback spellings fail closed.
func ParseAuthorize(q url.Values) (*AuthRequest, *Error) {
	return ParseAuthorizeFor(CustomerProfile, q)
}

// ParseAuthorizeFor checks the one fixed protocol tuple of the server's
// configured profile. Request parameters can never choose the identity store.
func ParseAuthorizeFor(profile Profile, q url.Values) (*AuthRequest, *Error) {
	cfg, valid := profileFor(profile)
	if !valid {
		return nil, ErrInvalidRequest
	}
	if !exactForm(q, []string{"response_type", "client_id", "redirect_uri", "scope", "state", "code_challenge", "code_challenge_method"}, []string{"lang"}) {
		return nil, ErrInvalidRequest
	}
	if q.Get("client_id") != cfg.clientID {
		return nil, ErrInvalidClient
	}
	if q.Get("redirect_uri") != cfg.redirectURI || q.Get("response_type") != "code" || q.Get("code_challenge_method") != "S256" ||
		!stateRE.MatchString(q.Get("state")) || !challengeRE.MatchString(q.Get("code_challenge")) {
		return nil, ErrInvalidRequest
	}
	if q.Get("scope") != Scope {
		return nil, ErrInvalidScope
	}
	lang := q.Get("lang")
	if lang != "" && lang != "zh" && lang != "en" {
		return nil, ErrInvalidRequest
	}
	return &AuthRequest{ClientID: cfg.clientID, RedirectURI: cfg.redirectURI, Scope: Scope,
		State: q.Get("state"), Challenge: q.Get("code_challenge"), Lang: normalizedLang(lang)}, nil
}

func exactForm(v url.Values, required, optional []string) bool {
	allowed := make(map[string]bool, len(required)+len(optional))
	for _, k := range required {
		allowed[k] = true
		if values, ok := v[k]; !ok || len(values) != 1 || values[0] == "" {
			return false
		}
	}
	for _, k := range optional {
		allowed[k] = true
	}
	for k, values := range v {
		if !allowed[k] || len(values) != 1 {
			return false
		}
	}
	return true
}

func normalizedLang(s string) string {
	if s == "en" {
		return s
	}
	return "zh"
}

func (s *Service) validRequest(r *AuthRequest) bool {
	cfg := s.profile()
	return r != nil && r.ClientID == cfg.clientID && r.RedirectURI == cfg.redirectURI && r.Scope == Scope &&
		stateRE.MatchString(r.State) && challengeRE.MatchString(r.Challenge) && digestRE.MatchString(r.Binding) && (r.Lang == "zh" || r.Lang == "en")
}

func (s *Service) validPrincipal(p *Principal, uid string, now int64) bool {
	if p == nil || p.ID != uid || !validText(uid, 256) || uid == "" || !p.Verified || p.Disabled ||
		!digestRE.MatchString(p.CredentialStamp) || p.ExpiresAt <= now || !validText(p.Name, 160) {
		return false
	}
	if s.Profile == AdminProfile {
		return p.Administrator && !p.Customer
	}
	return s.Profile == CustomerProfile && p.Customer && !p.Administrator
}

func validText(s string, maxRunes int) bool {
	if !utf8.ValidString(s) || utf8.RuneCountInString(s) > maxRunes {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func Digest(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

func challenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func equalDigest(a, b string) bool {
	aa, bb := sha256.Sum256([]byte(a)), sha256.Sum256([]byte(b))
	return subtle.ConstantTimeCompare(aa[:], bb[:]) == 1
}

func randomHex(prefix string) (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", ErrUnavailable
	}
	return prefix + hex.EncodeToString(b[:]), nil
}

func randomToken(prefix string) (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", ErrUnavailable
	}
	return prefix + base64.RawURLEncoding.EncodeToString(b[:]), nil
}

func (s *Service) now() int64 {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now().Unix()
}

func (s *Service) configured() bool {
	if s == nil {
		return false
	}
	_, valid := profileFor(s.Profile)
	return valid && s.Run != nil && s.Validate != nil && len(s.Secret) >= 32 && len(s.Secret) <= 4096 && strings.TrimSpace(s.Secret) == s.Secret
}

func (s *Service) authenticate(client, secret string) *Error {
	if !s.configured() {
		return ErrUnavailable
	}
	if client != s.profile().clientID || !equalDigest(secret, s.Secret) {
		return ErrInvalidClient
	}
	return nil
}

func (s *Service) opaqueRef(kind, uid, value string) string {
	h := hmac.New(sha256.New, []byte(s.Secret))
	cfg := s.profile()
	h.Write([]byte("openwises-forum/" + cfg.clientID + "\x00" + cfg.issuer + "\x00" + kind + "\x00" + uid + "\x00" + value))
	return hex.EncodeToString(h.Sum(nil))
}

type TokenResponse struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	ExpiresIn   int64  `json:"expires_in"`
	Scope       string `json:"scope"`
}

// IdentityResponse contains only identity data. Email and stored credential or
// session digests are deliberately excluded, even from error responses.
type IdentityResponse struct {
	Issuer      string `json:"issuer"`
	Subject     string `json:"subject"`
	DisplayName string `json:"display_name"`
	Lang        string `json:"lang"`
	Verified    bool   `json:"verified"`
	Active      bool   `json:"active"`
	ForumAdmin  bool   `json:"forum_admin"`
	ExpiresAt   int64  `json:"expires_at"`
	SID         string `json:"sid"`
	AuthVersion string `json:"auth_version"`
	// -14b claims (the forum's decoder ignores unknown keys, older forums
	// keep working): roles ["sharer"] for a sharer account, restricted
	// "none" | "muted" | "banned" from the account's ban state.
	Roles      []string `json:"roles"`
	Restricted string   `json:"restricted"`
}
