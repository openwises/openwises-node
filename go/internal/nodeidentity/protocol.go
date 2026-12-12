// protocol.go is a behavior-equivalent Go port of
// platform/app/openwises_identity/desktop_protocol.py (99 lines).
//
// Desktop protocol primitives. No routes/credentials are enabled by
// importing this package.
package identity

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"openwises/platform/internal/legacybrand"
)

// Protocol constants (Python desktop_protocol module constants).
const (
	ClientID         = legacybrand.DesktopClientID
	Callback         = legacybrand.DesktopCallback
	CodeTTL          = 180
	AccessTTL        = 300
	RefreshTTL       = 30 * 86400
	InstanceClientID = legacybrand.InstanceClientID
)

// Renamed clients (owner 2026-11-11: OpenWises everywhere). For one release
// each reviewed profile accepts its renamed pair next to ClientID/Callback.
// Stored rows, tokens, nonce contexts and device lists keep the profile's
// ClientID; only the authorization redirect goes to the callback the client
// asked for. Follow-up: make the renamed pair canonical, then drop the old.
const (
	RenamedClientID         = "openwises-desktop"
	RenamedCallback         = "com.openwises.desktop:/connect"
	RenamedInstanceClientID = "openwises-instance-agent"
	RenamedInstanceCallback = "com.openwises.instance:/connect"
)

// renamedPair is the renamed (client id, callback) of a reviewed profile.
func renamedPair(profile *ProtocolProfile) (string, string, bool) {
	switch profile {
	case DesktopProfile:
		return RenamedClientID, RenamedCallback, true
	case InstanceProfile:
		return RenamedInstanceClientID, RenamedInstanceCallback, true
	}
	return "", "", false
}

// renamedClient reports whether a request uses the profile's renamed client
// pair (redirectURI "" = a refresh, which carries no redirect).
func renamedClient(profile *ProtocolProfile, clientID, redirectURI string) bool {
	id, callback, ok := renamedPair(profile)
	return ok && clientID == id && (redirectURI == callback || redirectURI == "")
}

// IsClientID reports whether clientID names profile (its stored ClientID or
// its renamed client id).
func IsClientID(profile *ProtocolProfile, clientID string) bool {
	return clientID == profile.ClientID || renamedClient(profile, clientID, "")
}

// DefaultScopes is the desktop profile's default scope tuple.
var DefaultScopes = []string{"profile", "billing", "ai:chat"}

// ProtocolProfile is a fixed protocol profile (Python
// desktop_protocol.ProtocolProfile). Only the two reviewed profiles
// below are accepted anywhere; CheckedProfile enforces that.
type ProtocolProfile struct {
	ClientID       string
	Callback       string
	Scopes         []string // the full scope set, sorted
	DefaultScopes  []string
	TablePrefix    string
	TokenPrefix    string
	OpaqueOwnerIDs bool
}

// HasScope reports whether scope is in the profile's scope set.
func (p *ProtocolProfile) HasScope(scope string) bool {
	for _, s := range p.Scopes {
		if s == scope {
			return true
		}
	}
	return false
}

// DesktopProfile is the reviewed desktop pairing profile.
var DesktopProfile = &ProtocolProfile{
	ClientID:      ClientID,
	Callback:      Callback,
	Scopes:        []string{"ai:chat", "billing", "profile", "workspace:remote"},
	DefaultScopes: []string{"profile", "billing", "ai:chat"},
	TablePrefix:   "desktop_",
	TokenPrefix:   "wd_",
}

// InstanceProfile is the reviewed instance-agent profile: opaque owner
// IDs and a single heartbeat scope.
var InstanceProfile = &ProtocolProfile{
	ClientID:       InstanceClientID,
	Callback:       legacybrand.InstanceCallback,
	Scopes:         []string{"license:heartbeat"},
	DefaultScopes:  []string{"license:heartbeat"},
	TablePrefix:    "instance_identity_",
	TokenPrefix:    "wi_",
	OpaqueOwnerIDs: true,
}

func profilesEqual(a, b *ProtocolProfile) bool {
	if a.ClientID != b.ClientID || a.Callback != b.Callback ||
		a.TablePrefix != b.TablePrefix || a.TokenPrefix != b.TokenPrefix ||
		a.OpaqueOwnerIDs != b.OpaqueOwnerIDs ||
		len(a.Scopes) != len(b.Scopes) || len(a.DefaultScopes) != len(b.DefaultScopes) {
		return false
	}
	for i := range a.Scopes {
		if a.Scopes[i] != b.Scopes[i] {
			return false
		}
	}
	for i := range a.DefaultScopes {
		if a.DefaultScopes[i] != b.DefaultScopes[i] {
			return false
		}
	}
	return true
}

// CheckedProfile ports desktop_protocol.checked_profile: the value must
// be exactly one of the two reviewed profiles (by full equality); the
// canonical profile is returned.
func CheckedProfile(value *ProtocolProfile) (*ProtocolProfile, error) {
	if value == nil {
		return nil, errors.New("Fixed protocol profile required")
	}
	for _, candidate := range []*ProtocolProfile{DesktopProfile, InstanceProfile} {
		if profilesEqual(value, candidate) {
			return candidate, nil
		}
	}
	return nil, errors.New("Unreviewed protocol profile")
}

var verifierPattern = regexp.MustCompile(`^[A-Za-z0-9._~-]{43,128}$`)

// Challenge ports desktop_protocol.challenge: the PKCE S256 challenge
// for a verifier of the reviewed shape.
func Challenge(verifier string) (string, error) {
	if !verifierPattern.MatchString(verifier) {
		return "", errInvalidGrant()
	}
	sum := sha256.Sum256([]byte(verifier))
	return B64(sum[:]), nil
}

// AuthorizationParams is the validated authorization parameter set
// (the dict returned by desktop_protocol.authorization_parameters).
type AuthorizationParams struct {
	ClientID    string
	RedirectURI string
	State       string
	Challenge   string
	DPoPJKT     string
	Scopes      []string
}

var statePattern = regexp.MustCompile(`^[A-Za-z0-9_-]{22,128}$`)

func paramString(params map[string]any, key string) (string, bool) {
	v, present := params[key]
	if !present {
		return "", false
	}
	s, ok := v.(string)
	return s, ok
}

// AuthorizationParameters ports desktop_protocol.authorization_parameters:
// validate a client authorization request against a fixed profile. A nil
// profile means the desktop profile, as in Python. Parameter values are
// any so non-string values fail exactly like Python's duck-typed checks.
func AuthorizationParameters(parameters map[string]any, profile *ProtocolProfile) (*AuthorizationParams, error) {
	if profile == nil {
		profile = DesktopProfile
	}
	profile, err := CheckedProfile(profile)
	if err != nil {
		return nil, err
	}
	callback := profile.Callback
	client, _ := paramString(parameters, "client_id")
	redirect, _ := paramString(parameters, "redirect_uri")
	if redirect != "" && renamedClient(profile, client, redirect) {
		_, callback, _ = renamedPair(profile)
	} else {
		if s, ok := paramString(parameters, "client_id"); !ok || s != profile.ClientID {
			return nil, errInvalidRequest()
		}
		if s, ok := paramString(parameters, "redirect_uri"); !ok || s != profile.Callback {
			return nil, errInvalidRequest()
		}
	}
	if s, ok := paramString(parameters, "code_challenge_method"); !ok || s != "S256" {
		return nil, errInvalidRequest()
	}
	for _, key := range []string{"code_challenge", "dpop_jkt"} {
		s, _ := paramString(parameters, key)
		raw, err := Unb64(s)
		if err != nil || len(raw) != 32 {
			return nil, errInvalidRequest()
		}
	}
	state, _ := paramString(parameters, "state")
	if !statePattern.MatchString(state) {
		return nil, errInvalidRequest()
	}
	scope := strings.Join(profile.DefaultScopes, " ")
	if raw, present := parameters["scope"]; present {
		s, ok := raw.(string)
		if !ok {
			return nil, pairingError("invalid_scope", 400)
		}
		scope = s
	}
	if len([]rune(scope)) > 128 {
		return nil, pairingError("invalid_scope", 400)
	}
	seen := map[string]bool{}
	var scopes []string
	for _, item := range strings.Fields(scope) {
		if !seen[item] {
			seen[item] = true
			scopes = append(scopes, item)
		}
	}
	sort.Strings(scopes)
	if len(scopes) == 0 {
		return nil, pairingError("invalid_scope", 400)
	}
	for _, item := range scopes {
		if !profile.HasScope(item) {
			return nil, pairingError("invalid_scope", 400)
		}
	}
	challenge, _ := paramString(parameters, "code_challenge")
	jkt, _ := paramString(parameters, "dpop_jkt")
	return &AuthorizationParams{
		ClientID: profile.ClientID, RedirectURI: callback, State: state,
		Challenge: challenge, DPoPJKT: jkt, Scopes: scopes,
	}, nil
}

// VerifyChallenge ports desktop_protocol.verify_challenge: constant-time
// comparison of a verifier's challenge against the stored expectation.
func VerifyChallenge(verifier, expected string) error {
	challenge, err := Challenge(verifier)
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare([]byte(challenge), []byte(expected)) != 1 {
		return errInvalidGrant()
	}
	return nil
}

var canonicalUUIDPattern = regexp.MustCompile(
	`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// CanonicalUUID reports whether s is already in canonical UUID form.
// Python's checks are "str(uuid.UUID(s)) == s", whose accepted set is
// exactly the lowercase hyphenated form (any input needing normalization
// fails the equality), so a shape check is equivalent.
func CanonicalUUID(s string) bool { return canonicalUUIDPattern.MatchString(s) }

// NewUUIDString returns a random RFC 4122 version-4 UUID in canonical
// form (Python str(uuid.uuid4())).
func NewUUIDString() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	const hexdigits = "0123456789abcdef"
	var out [36]byte
	pos := 0
	for i, v := range b {
		if i == 4 || i == 6 || i == 8 || i == 10 {
			out[pos] = '-'
			pos++
		}
		out[pos] = hexdigits[v>>4]
		out[pos+1] = hexdigits[v&0x0f]
		pos += 2
	}
	return string(out[:])
}

// Identity ports desktop_protocol.identity: validate a site origin and
// site ID pair, returning the canonical origin and the site ID. Sites
// need no alliance membership; anything unconfigured is a 503 pairing
// error, never a silent default.
func Identity(origin, siteID string) (string, string, error) {
	canonical := CanonicalHTTPSOrigin(origin)
	if canonical == "" || !CanonicalUUID(siteID) {
		return "", "", pairingError("site_not_configured", 503)
	}
	return canonical, siteID, nil
}

// CallbackURL ports desktop_protocol.callback: the reverse-domain
// callback URL for a verified pending request and a fresh code. Query
// parameters keep Python's urlencode insertion order (site, state, code).
func CallbackURL(origin, state, code string) string {
	return CallbackURLFor(Callback, origin, state, code)
}

// CallbackURLFor is CallbackURL for the callback the client asked for
// (AuthorizationParams.RedirectURI: Callback or RenamedCallback).
func CallbackURLFor(callback, origin, state, code string) string {
	return callback + "?site=" + url.QueryEscape(origin) +
		"&state=" + url.QueryEscape(state) + "&code=" + url.QueryEscape(code)
}
