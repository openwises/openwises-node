// receipt.go is a behavior-equivalent Go port of
// platform/app/openwises_licensing/receipt.py (106 lines). The strict
// base64url / strict-JSON helpers it borrows from
// platform/app/openwises_identity/desktop_dpop.py (b64, unb64, _json) are
// the canonical ports in internal/identity; the local names below are
// thin delegating wrappers kept for this package's call sites.
//
// Purpose-bound ES256 license receipts; no key generation, files, HTTP or
// JWKS fetch. PyJWT's decode step is replaced by direct ECDSA verification:
// issuer/audience/subject and every claim are checked explicitly against the
// injected clock before the signature is verified, exactly as the Python
// code checks them around jwt.decode.
package licensing

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"math/big"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"openwises/platform/internal/identity"
)

// ReceiptType / ReceiptAudience are the JWT typ and aud of a license
// receipt (Python TYPE/AUDIENCE). The Legacy* pair is the pre-rename
// protocol: verification still accepts either pair (typ and aud from the
// same pair); the authority issues the pair AllNodesAcceptOpenWisesReceipt
// selects (the pre-rename pair until every installable agent accepts both).
const (
	ReceiptType           = "openwises-license+jwt"
	ReceiptAudience       = "openwises-instance-license-v1"
	LegacyReceiptType     = "wisespi-license+jwt"
	LegacyReceiptAudience = "wisespi-instance-license-v1"
)

// receiptAudienceFor is the aud that belongs to an accepted typ ("" = not
// accepted).
func receiptAudienceFor(typ any) string {
	switch typ {
	case ReceiptType:
		return ReceiptAudience
	case LegacyReceiptType:
		return LegacyReceiptAudience
	}
	return ""
}

// AllNodesAcceptOpenWisesReceipt says every installable node agent
// verifies the OpenWises pair. Until then (public node release 1.0.3 ships
// an agent that accepts only the pre-rename pair; 1.0.4 ships one that
// accepts both) the authority keeps issuing the pre-rename pair, while
// verification accepts both. Flip only after the coordinator confirms
// that 1.0.4 is the only installable release (hotfix 2026-11-13: new 1.0.3
// installs failed every heartbeat with invalid_license_receipt).
const AllNodesAcceptOpenWisesReceipt = false

// issueReceiptType / issueReceiptAudience are what IssueReceipt signs.
var issueReceiptType, issueReceiptAudience = issuedReceiptPair()

func issuedReceiptPair() (string, string) {
	if AllNodesAcceptOpenWisesReceipt {
		return ReceiptType, ReceiptAudience
	}
	return LegacyReceiptType, LegacyReceiptAudience
}

// ErrReceipt is the Go analog of receipt.ReceiptError; its message matches
// the Python exception's fixed message.
var ErrReceipt = errors.New("invalid_license_receipt")

var receiptClaimNames = []string{
	"iss", "aud", "sub", "iat", "nbf", "exp", "jti", "owner_id", "order_id",
	"license_id", "instance_id", "revision", "entitlement_end", "challenge_id",
	"sequence",
}

var (
	identifierPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{16,128}$`)
	kidPattern        = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	integerSyntax     = regexp.MustCompile(`^-?[0-9]+$`)
	domainLabel       = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
)

// Identifier ports receipt.identifier: a 16-128 char URL-safe identifier.
func Identifier(value string) bool { return identifierPattern.MatchString(value) }

// b64Encode delegates to the canonical port (identity.B64).
func b64Encode(raw []byte) string { return identity.B64(raw) }

var errBase64 = errors.New("invalid base64url")

// unb64 delegates to the canonical port (identity.Unb64): alphabet-checked,
// canonical (re-encoding must reproduce the input exactly, so no padding
// and no wasted bits). Failures keep this package's errBase64 sentinel.
func unb64(value string) ([]byte, error) {
	raw, err := identity.Unb64(value)
	if err != nil {
		return nil, errBase64
	}
	return raw, nil
}

// parseStrictJSON delegates to the canonical port
// (identity.ParseStrictJSON): duplicate object keys are rejected and
// numbers keep their literal form (json.Number) so integer-type checks
// match Python's json module, where "1.0" is a float and never an int.
func parseStrictJSON(data []byte) (any, error) { return identity.ParseStrictJSON(data) }

// strictJSONObjectB64 decodes one JWT segment the way receipt.py does via
// desktop_dpop._json: strict base64url, strict JSON, top level must be an
// object.
func strictJSONObjectB64(segment string) (map[string]any, error) {
	raw, err := unb64(segment)
	if err != nil {
		return nil, err
	}
	v, err := parseStrictJSON(raw)
	if err != nil {
		return nil, err
	}
	obj, ok := v.(map[string]any)
	if !ok {
		return nil, errors.New("JSON top level is not an object")
	}
	return obj, nil
}

// claimInt enforces Python's integer() on a parsed JSON claim: the literal
// must be a bare integer (no fraction/exponent), fit in int64 (Python checks
// the value against 2**63-1) and be >= 0.
func claimInt(v any) (int64, bool) {
	num, ok := v.(json.Number)
	if !ok || !integerSyntax.MatchString(num.String()) {
		return 0, false
	}
	n, err := strconv.ParseInt(num.String(), 10, 64)
	if err != nil || n < 0 {
		return 0, false
	}
	return n, true
}

// CanonicalOrigin ports receipt.canonical_origin: only a canonical public
// HTTPS origin (scheme + lowercase dotted domain, no port/userinfo/path) is
// accepted as a configured issuer.
func CanonicalOrigin(value string) (string, error) {
	if len(value) > 255 {
		return "", errors.New("Invalid configured issuer")
	}
	u, err := url.Parse(value)
	if err != nil {
		return "", errors.New("Canonical HTTPS issuer origin required")
	}
	host := u.Hostname()
	if strings.ToLower(u.Scheme) != "https" || host == "" || u.User != nil || u.Host != host ||
		host != strings.ToLower(host) || !strings.Contains(host, ".") ||
		u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return "", errors.New("Canonical HTTPS issuer origin required")
	}
	if value != "https://"+host || strings.HasSuffix(host, ".local") ||
		strings.HasSuffix(host, ".internal") || strings.HasSuffix(host, ".localhost") {
		return "", errors.New("Canonical public issuer domain required")
	}
	if ip := net.ParseIP(host); ip != nil {
		return "", errors.New("Issuer must be a domain")
	}
	labels := strings.Split(host, ".")
	allDigits := true
	for _, label := range labels {
		if label == "" || !isAllDigits(label) {
			allDigits = false
		}
	}
	if allDigits {
		return "", errors.New("Issuer must be a domain")
	}
	for _, label := range labels {
		if !domainLabel.MatchString(label) {
			return "", errors.New("Canonical issuer domain required")
		}
	}
	return value, nil
}

func isAllDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return len(s) > 0
}

// ReceiptTrust pins the receipt issuer and its ES256 keys
// (Python receipt.ReceiptTrust). Keys are copied at construction; the trust
// is immutable afterwards, like Python's MappingProxyType copy.
type ReceiptTrust struct {
	Issuer string
	keys   map[string]*ecdsa.PublicKey
}

// NewReceiptTrust validates the issuer origin and every pinned key.
func NewReceiptTrust(issuer string, keys map[string]*ecdsa.PublicKey) (*ReceiptTrust, error) {
	if _, err := CanonicalOrigin(issuer); err != nil {
		return nil, err
	}
	if len(keys) == 0 {
		return nil, errors.New("Pinned receipt keys required")
	}
	copied := make(map[string]*ecdsa.PublicKey, len(keys))
	for kid, key := range keys {
		if !kidPattern.MatchString(kid) {
			return nil, errors.New("Invalid pinned key ID")
		}
		if key == nil || key.Curve != elliptic.P256() {
			return nil, errors.New("P-256 public key required")
		}
		copied[kid] = key
	}
	return &ReceiptTrust{Issuer: issuer, keys: copied}, nil
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] > 0x7f {
			return false
		}
	}
	return true
}

// VerifyReceipt ports receipt.verify_receipt: verify a receipt for incoming
// acceptance OR cache revalidation. journal recording separately enforces
// fresh-reply age and atomic replay watermarks. No caller-provided verified
// flag is read from the token. Every failure is ErrReceipt.
func VerifyReceipt(token string, trust *ReceiptTrust, binding *Binding, expectedChallenge string, now int64) (*Lease, error) {
	if trust == nil || !ValidBinding(binding) || now < 0 || !Identifier(expectedChallenge) {
		return nil, ErrReceipt
	}
	if len(token) > 8192 || !isASCII(token) || strings.Count(token, ".") != 2 {
		return nil, ErrReceipt
	}
	parts := strings.Split(token, ".")
	header, err := strictJSONObjectB64(parts[0])
	if err != nil {
		return nil, ErrReceipt
	}
	claims, err := strictJSONObjectB64(parts[1])
	if err != nil {
		return nil, ErrReceipt
	}
	if len(header) != 3 {
		return nil, ErrReceipt
	}
	audience := receiptAudienceFor(header["typ"])
	if audience == "" || header["alg"] != "ES256" {
		return nil, ErrReceipt
	}
	kid, ok := header["kid"].(string)
	if !ok {
		return nil, ErrReceipt
	}
	pub, ok := trust.keys[kid]
	if !ok {
		return nil, ErrReceipt
	}
	sig, err := unb64(parts[2])
	if err != nil || len(sig) != 64 {
		return nil, ErrReceipt
	}
	if len(claims) != len(receiptClaimNames) {
		return nil, ErrReceipt
	}
	for _, name := range receiptClaimNames {
		if _, ok := claims[name]; !ok {
			return nil, ErrReceipt
		}
	}
	claimStr := func(name string) (string, bool) {
		v, ok := claims[name].(string)
		return v, ok
	}
	for name, want := range map[string]string{
		"iss": trust.Issuer, "aud": audience, "sub": binding.InstanceID,
		"owner_id": binding.OwnerID, "order_id": binding.OrderID,
		"license_id": binding.LicenseID, "instance_id": binding.InstanceID,
	} {
		if v, ok := claimStr(name); !ok || v != want {
			return nil, ErrReceipt
		}
	}
	challenge, ok := claimStr("challenge_id")
	if !ok || challenge != expectedChallenge || !Identifier(challenge) {
		return nil, ErrReceipt
	}
	jti, ok := claimStr("jti")
	if !ok || !Identifier(jti) {
		return nil, ErrReceipt
	}
	nums := make(map[string]int64, 6)
	for _, name := range []string{"iat", "nbf", "exp", "revision", "entitlement_end", "sequence"} {
		v, ok := claimInt(claims[name])
		if !ok {
			return nil, ErrReceipt
		}
		nums[name] = v
	}
	if nums["sequence"] < 1 {
		return nil, ErrReceipt
	}
	iat, exp, entitlementEnd := nums["iat"], nums["exp"], nums["entitlement_end"]
	if nums["nbf"] != iat || iat > now || now >= exp || entitlementEnd <= iat {
		return nil, ErrReceipt
	}
	wantExp := iat + OfflineSeconds
	if entitlementEnd < wantExp {
		wantExp = entitlementEnd
	}
	if exp != wantExp {
		return nil, ErrReceipt
	}
	r := new(big.Int).SetBytes(sig[:32])
	s := new(big.Int).SetBytes(sig[32:])
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if !ecdsa.Verify(pub, digest[:], r, s) {
		return nil, ErrReceipt
	}
	return &Lease{
		LicenseID: binding.LicenseID, InstanceID: binding.InstanceID,
		Revision: nums["revision"], IssuedAt: iat, ExpiresAt: exp,
		EntitlementEnd: entitlementEnd, SignatureVerified: true,
		ChallengeID: challenge, Sequence: nums["sequence"], ReceiptID: jti,
	}, nil
}

// IssueReceipt ports receipt.issue_receipt: the authority-side pure signer.
// The input snapshot/sequence must come from a trusted transaction after
// instance authentication. No authority store/route is supplied. The issued
// token is self-verified before it is returned, exactly as in Python.
func IssueReceipt(priv *ecdsa.PrivateKey, kid, issuer string, binding *Binding, now, revision, entitlementEnd, sequence int64, challengeID, receiptID string) (string, error) {
	if priv == nil || priv.Curve != elliptic.P256() {
		return "", errors.New("P-256 private key required")
	}
	trust, err := NewReceiptTrust(issuer, map[string]*ecdsa.PublicKey{kid: &priv.PublicKey})
	if err != nil {
		return "", err
	}
	if !ValidBinding(binding) || now < 0 || revision < 0 || entitlementEnd < 0 || sequence < 0 {
		return "", ErrReceipt
	}
	exp := now + OfflineSeconds
	if entitlementEnd < exp {
		exp = entitlementEnd
	}
	headerJSON, err := json.Marshal(map[string]string{"alg": "ES256", "kid": kid, "typ": issueReceiptType})
	if err != nil {
		return "", err
	}
	claimsJSON, err := json.Marshal(map[string]any{
		"iss": issuer, "aud": issueReceiptAudience, "sub": binding.InstanceID,
		"iat": now, "nbf": now, "exp": exp, "jti": receiptID,
		"owner_id": binding.OwnerID, "order_id": binding.OrderID,
		"license_id": binding.LicenseID, "instance_id": binding.InstanceID,
		"revision": revision, "entitlement_end": entitlementEnd,
		"challenge_id": challengeID, "sequence": sequence,
	})
	if err != nil {
		return "", err
	}
	signing := b64Encode(headerJSON) + "." + b64Encode(claimsJSON)
	digest := sha256.Sum256([]byte(signing))
	r, s, err := ecdsa.Sign(rand.Reader, priv, digest[:])
	if err != nil {
		return "", err
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	token := signing + "." + b64Encode(sig)
	if _, err := VerifyReceipt(token, trust, binding, challengeID, now); err != nil {
		return "", err
	}
	return token, nil
}
