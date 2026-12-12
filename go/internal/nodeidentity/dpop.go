// dpop.go is a behavior-equivalent Go port of
// platform/app/openwises_identity/desktop_dpop.py (142 lines).
//
// Strict DPoP verification; nonce signing is purpose-scoped HMAC. Pure
// code: no global settings, files, database, network or real-user
// credentials. Replay IDs must be atomically reserved before grant/token
// processing (see Store.ReserveProof).
//
// Port notes: PyJWT's decode step is replaced by direct ECDSA
// verification, the same approach as internal/licensing's receipt
// verifier: the header shape, claim set and every claim are checked
// explicitly before the signature is verified, exactly as the Python code
// checks them around jwt.decode. Algorithms are never inferred from
// attacker-controlled headers and no jku/x5u URL is ever fetched.
package identity

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"math/big"
	"regexp"

	"openwises/platform/internal/legacybrand"
)

var jtiPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{16,128}$`)

// PublicThumbprint ports desktop_dpop.public_thumbprint: the RFC 7638
// thumbprint of a P-256 JWK. The JWK must contain exactly the members
// kty/crv/x/y with kty "EC", crv "P-256" and 32-byte coordinates; any
// extra member (including a private "d") is rejected.
func PublicThumbprint(jwk map[string]any) (string, error) {
	if len(jwk) != 4 {
		return "", NewProofError()
	}
	kty, ok1 := jwk["kty"].(string)
	crv, ok2 := jwk["crv"].(string)
	xs, ok3 := jwk["x"].(string)
	ys, ok4 := jwk["y"].(string)
	if !ok1 || !ok2 || !ok3 || !ok4 || kty != "EC" || crv != "P-256" {
		return "", NewProofError()
	}
	x, err := Unb64(xs)
	if err != nil || len(x) != 32 {
		return "", NewProofError()
	}
	y, err := Unb64(ys)
	if err != nil || len(y) != 32 {
		return "", NewProofError()
	}
	// Python: json.dumps(jwk, sort_keys=True, separators=(",", ":"),
	// ensure_ascii=True). All four values are fixed strings or base64url,
	// so the canonical form is this exact rendering.
	canonical := `{"crv":"P-256","kty":"EC","x":` + pyJSONString(xs) + `,"y":` + pyJSONString(ys) + `}`
	sum := sha256.Sum256([]byte(canonical))
	return B64(sum[:]), nil
}

func ecPublicKey(jwk map[string]any) (*ecdsa.PublicKey, error) {
	xs, ok1 := jwk["x"].(string)
	ys, ok2 := jwk["y"].(string)
	if !ok1 || !ok2 {
		return nil, NewProofError()
	}
	x, err := Unb64(xs)
	if err != nil {
		return nil, err
	}
	y, err := Unb64(ys)
	if err != nil {
		return nil, err
	}
	pub := &ecdsa.PublicKey{
		Curve: elliptic.P256(),
		X:     new(big.Int).SetBytes(x),
		Y:     new(big.Int).SetBytes(y),
	}
	if !elliptic.P256().IsOnCurve(pub.X, pub.Y) {
		return nil, NewProofError()
	}
	return pub, nil
}

// Proof is a verified DPoP proof (Python desktop_dpop.Proof). Verifying a
// proof does NOT record or consume its JTI; replay reservation is the
// caller's transaction (Store.ReserveProof).
type Proof struct {
	Thumbprint string
	JTI        string
	IssuedAt   int64
}

// Nonces issues and validates opaque, short-lived, issuer/site/device
// bound DPoP nonce values (Python desktop_dpop.Nonces). Never
// authentication tokens.
type Nonces struct {
	Key    []byte
	SiteID string
	// Rand, when set, replaces crypto/rand for the 16 random nonce bytes
	// (secrets.token_bytes; deterministic replay tests only).
	Rand io.Reader
}

// NewNonces validates the nonce context: an HMAC key of at least 32 bytes
// and a non-empty site/context identifier.
func NewNonces(key []byte, siteID string) (*Nonces, error) {
	if len(key) < 32 || siteID == "" {
		return nil, errInvalidNonceContext
	}
	return &Nonces{Key: key, SiteID: siteID}, nil
}

var errInvalidNonceContext = errors.New("Invalid nonce context")

// nonceLabel is the MAC domain of issued server nonces; legacyNonceLabel
// (pre-rename) is still accepted, so nonces issued just before an upgrade
// stay valid for their 120 s life (follow-up: drop it after one release).
const (
	nonceLabel       = "openwises.desktop.dpop.nonce.v1"
	legacyNonceLabel = legacybrand.DPoPNonceLabel
)

func (n *Nonces) mac(body []byte, thumbprint string) []byte {
	return n.macWith(nonceLabel, body, thumbprint)
}

func (n *Nonces) macWith(label string, body []byte, thumbprint string) []byte {
	h := hmac.New(sha256.New, n.Key)
	h.Write([]byte(label + "\x00"))
	h.Write([]byte(pyCompactArray(n.SiteID, thumbprint)))
	h.Write([]byte{0})
	h.Write(body)
	return h.Sum(nil)
}

// Issue mints a nonce for a device thumbprint at time now.
func (n *Nonces) Issue(thumbprint string, now int64) (string, error) {
	raw, err := Unb64(thumbprint)
	if err != nil || len(raw) != 32 {
		return "", NewProofError()
	}
	body := make([]byte, 24)
	binary.BigEndian.PutUint64(body[:8], uint64(now))
	src := n.Rand
	if src == nil {
		src = rand.Reader
	}
	if _, err := io.ReadFull(src, body[8:]); err != nil {
		return "", err
	}
	return B64(append(body, n.mac(body, thumbprint)...)), nil
}

// Valid reports whether nonce is a live nonce for thumbprint at now
// (issued within [now-120, now+5] and correctly MACed). It never fails
// with an error; every malformed input is simply invalid, as in Python.
func (n *Nonces) Valid(nonce, thumbprint string, now int64) bool {
	raw, err := Unb64(nonce)
	if err != nil || len(raw) != 56 {
		return false
	}
	body, signature := raw[:24], raw[24:]
	issuedU := binary.BigEndian.Uint64(body[:8])
	if issuedU > math.MaxInt64 {
		return false
	}
	issued := int64(issuedU)
	return now-120 <= issued && issued <= now+5 &&
		(hmac.Equal(signature, n.mac(body, thumbprint)) ||
			hmac.Equal(signature, n.macWith(legacyNonceLabel, body, thumbprint)))
}

var proofClaimNames = map[string]bool{
	"jti": true, "iat": true, "htm": true, "htu": true, "ath": true, "nonce": true,
}

// Verify ports desktop_dpop.verify: verify a DPoP proof for one
// method/target at time now. accessToken is nil when the request carries
// no access token (Python's None); when it is set, the proof's ath claim
// must be the token's SHA-256 thumbprint, and when it is nil an ath claim
// is itself a failure. A stale or missing server nonce yields a
// *ProofError with code "use_dpop_nonce" and the device thumbprint.
func Verify(proof string, method, target string, now int64, nonces *Nonces, accessToken *string) (*Proof, error) {
	if len(proof) > 8192 || countByte(proof, '.') != 2 {
		return nil, NewProofError()
	}
	parts := splitProof(proof)
	header, err := strictObjectB64(parts[0])
	if err != nil {
		return nil, err
	}
	claims, err := strictObjectB64(parts[1])
	if err != nil {
		return nil, err
	}
	if len(header) != 3 {
		return nil, NewProofError()
	}
	typ, ok1 := header["typ"].(string)
	alg, ok2 := header["alg"].(string)
	jwkRaw, ok3 := header["jwk"]
	if !ok1 || !ok2 || !ok3 || typ != "dpop+jwt" || alg != "ES256" {
		return nil, NewProofError()
	}
	jwk, ok := jwkRaw.(map[string]any)
	if !ok {
		return nil, NewProofError()
	}
	thumbprint, err := PublicThumbprint(jwk)
	if err != nil {
		return nil, err
	}
	for name := range claims {
		if !proofClaimNames[name] {
			return nil, NewProofError()
		}
	}
	iat, ok := strictInt(claims["iat"])
	if !ok || !(now-60 <= iat && iat <= now+10) {
		return nil, NewProofError()
	}
	jti, ok := claims["jti"].(string)
	if !ok || !jtiPattern.MatchString(jti) {
		return nil, NewProofError()
	}
	if htm, ok := claims["htm"].(string); !ok || htm != method {
		return nil, NewProofError()
	}
	if htu, ok := claims["htu"].(string); !ok || htu != target {
		return nil, NewProofError()
	}
	pub, err := ecPublicKey(jwk)
	if err != nil {
		return nil, err
	}
	sig, err := unb64Lenient(parts[2])
	if err != nil || len(sig) != 64 {
		return nil, NewProofError()
	}
	r := new(big.Int).SetBytes(sig[:32])
	s := new(big.Int).SetBytes(sig[32:])
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if !ecdsa.Verify(pub, digest[:], r, s) {
		return nil, NewProofError()
	}
	if accessToken != nil {
		sum := sha256.Sum256([]byte(*accessToken))
		expected := B64(sum[:])
		ath, ok := claims["ath"].(string)
		if !ok || !hmac.Equal([]byte(ath), []byte(expected)) {
			return nil, NewProofError()
		}
	} else if _, present := claims["ath"]; present {
		return nil, NewProofError()
	}
	nonceValid := false
	if nonce, isStr := claims["nonce"].(string); isStr && nonces != nil {
		nonceValid = nonces.Valid(nonce, thumbprint, now)
	}
	if !nonceValid {
		return nil, &ProofError{Code: "use_dpop_nonce", Thumbprint: thumbprint}
	}
	return &Proof{Thumbprint: thumbprint, JTI: jti, IssuedAt: iat}, nil
}

func countByte(s string, c byte) int {
	n := 0
	for i := 0; i < len(s); i++ {
		if s[i] == c {
			n++
		}
	}
	return n
}

func splitProof(proof string) []string {
	parts := make([]string, 0, 3)
	start := 0
	for i := 0; i < len(proof); i++ {
		if proof[i] == '.' {
			parts = append(parts, proof[start:i])
			start = i + 1
		}
	}
	return append(parts, proof[start:])
}
