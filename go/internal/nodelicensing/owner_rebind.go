package licensing

// owner_rebind.go — the centre-signed owner rebind (admin node transfer,
// 2026-11-27; spec docs/node-owner-rebind-spec.md). After a transfer the
// centre hands the node's agent one compact ES256 token over the
// node-config exchange; the agent verifies it with the same pinned
// receipt keys and issuer it already verifies license receipts with
// (ReceiptTrust: receipt_keys + origin of the agent config) and swaps its
// local owner/order/license binding without a redeploy.
//
// Token: base64url(header) "." base64url(claims) "." base64url(r||s),
// the signature ES256 (P-256, SHA-256) over the first two segments as
// sent, exactly like a license receipt.
//
//	header {"alg":"ES256","kid":"<receipt kid>","typ":OwnerRebindType}
//	claims {"iss","aud":OwnerRebindAudience,"sub":<instance_id>,
//	        "iat","nbf"(=iat),"exp","jti":<nonce>,"rebind_id",
//	        "instance_id","from_owner_id","from_order_id",
//	        "from_license_id","owner_id","order_id","license_id",
//	        "revision","reason"}
//
// The verifier is strict: exact header and claim sets, the issuer and
// audience, sub = instance_id = the agent's own instance, the from_*
// binding equal to the agent's current binding, a new owner, revision
// above the last revision the agent applied, iat <= now < exp, exp - iat
// <= OwnerRebindMaxTTL, a nonce the agent has not seen, then the
// signature. Each refusal has its own code (the agent's ack code).

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"math/big"
	"strings"
)

// Wire names of the owner rebind token.
const (
	OwnerRebindType     = "openwises-owner-rebind+jwt"
	OwnerRebindAudience = "openwises-instance-owner-rebind-v1"
	// OwnerRebindMaxTTL bounds exp - iat (7 days, the mail confirm
	// window of a transfer).
	OwnerRebindMaxTTL = 7 * Day
)

// Owner rebind reasons (claim "reason"; never free text).
const (
	RebindReasonAdmin = "admin_transfer"  // an administrator with a reason and step-up
	RebindReasonOwner = "owner_confirmed" // the old owner confirmed by mail
)

// OwnerRebind is one rebind: the instance moves from From to To.
type OwnerRebind struct {
	RebindID string  `json:"rebind_id"`
	Nonce    string  `json:"jti"`
	From     Binding `json:"from"`
	To       Binding `json:"to"`
	Revision int64   `json:"revision"`
	IssuedAt int64   `json:"iat"`
	Expires  int64   `json:"exp"`
	Reason   string  `json:"reason"`
	// SignatureVerified is set only by VerifyOwnerRebind.
	SignatureVerified bool `json:"-"`
}

// RebindError is a refusal; Code is the agent's ack code.
type RebindError struct{ Code string }

func (e *RebindError) Error() string { return "owner_rebind_" + e.Code }

// Refusal codes of VerifyOwnerRebind (spec: error codes).
var (
	ErrRebindMalformed = &RebindError{"malformed"} // shape, header, claim set, types
	ErrRebindIssuer    = &RebindError{"issuer"}    // iss / aud / kid not trusted
	ErrRebindInstance  = &RebindError{"instance"}  // sub / instance_id not this node
	ErrRebindBinding   = &RebindError{"binding"}   // from_* is not the node's binding, or no owner change
	ErrRebindStale     = &RebindError{"stale"}     // revision not above the last applied one
	ErrRebindExpired   = &RebindError{"expired"}   // now outside [iat, exp) or exp - iat too long
	ErrRebindReplay    = &RebindError{"replay"}    // nonce already seen
	ErrRebindSignature = &RebindError{"signature"} // ES256 check failed
)

var ownerRebindClaimNames = []string{
	"iss", "aud", "sub", "iat", "nbf", "exp", "jti", "rebind_id", "instance_id",
	"from_owner_id", "from_order_id", "from_license_id", "owner_id", "order_id",
	"license_id", "revision", "reason",
}

func validRebindReason(s string) bool { return s == RebindReasonAdmin || s == RebindReasonOwner }

// validOwnerRebind checks the fields an issuer must supply.
func validOwnerRebind(r *OwnerRebind) bool {
	return r != nil && Identifier(r.RebindID) && Identifier(r.Nonce) && ValidBinding(&r.From) && ValidBinding(&r.To) &&
		r.From.InstanceID == r.To.InstanceID && r.From.OwnerID != r.To.OwnerID && r.Revision >= 1 &&
		r.IssuedAt >= 0 && r.Expires > r.IssuedAt && r.Expires-r.IssuedAt <= OwnerRebindMaxTTL && validRebindReason(r.Reason)
}

// IssueOwnerRebind signs r with the receipt key (kid, issuer: the same
// pair IssueReceipt uses) and self-verifies the token.
func IssueOwnerRebind(priv *ecdsa.PrivateKey, kid, issuer string, r OwnerRebind) (string, error) {
	if priv == nil || priv.Curve != elliptic.P256() {
		return "", errors.New("P-256 private key required")
	}
	trust, err := NewReceiptTrust(issuer, map[string]*ecdsa.PublicKey{kid: &priv.PublicKey})
	if err != nil {
		return "", err
	}
	if !validOwnerRebind(&r) {
		return "", ErrRebindMalformed
	}
	headerJSON, err := json.Marshal(map[string]string{"alg": "ES256", "kid": kid, "typ": OwnerRebindType})
	if err != nil {
		return "", err
	}
	claimsJSON, err := json.Marshal(map[string]any{
		"iss": issuer, "aud": OwnerRebindAudience, "sub": r.To.InstanceID,
		"iat": r.IssuedAt, "nbf": r.IssuedAt, "exp": r.Expires, "jti": r.Nonce,
		"rebind_id": r.RebindID, "instance_id": r.To.InstanceID,
		"from_owner_id": r.From.OwnerID, "from_order_id": r.From.OrderID, "from_license_id": r.From.LicenseID,
		"owner_id": r.To.OwnerID, "order_id": r.To.OrderID, "license_id": r.To.LicenseID,
		"revision": r.Revision, "reason": r.Reason,
	})
	if err != nil {
		return "", err
	}
	signing := b64Encode(headerJSON) + "." + b64Encode(claimsJSON)
	digest := sha256.Sum256([]byte(signing))
	rr, ss, err := ecdsa.Sign(rand.Reader, priv, digest[:])
	if err != nil {
		return "", err
	}
	sig := make([]byte, 64)
	rr.FillBytes(sig[:32])
	ss.FillBytes(sig[32:])
	token := signing + "." + b64Encode(sig)
	if _, err := VerifyOwnerRebind(token, trust, &r.From, r.Revision-1, nil, r.IssuedAt); err != nil {
		return "", err
	}
	return token, nil
}

// VerifyOwnerRebind verifies token for the agent whose current binding
// is current and whose last applied binding revision is lastRevision.
// seen reports a nonce the agent already accepted (nil = none). Every
// failure is a *RebindError.
func VerifyOwnerRebind(token string, trust *ReceiptTrust, current *Binding, lastRevision int64, seen func(nonce string) bool, now int64) (*OwnerRebind, error) {
	if trust == nil || !ValidBinding(current) || now < 0 || lastRevision < 0 {
		return nil, ErrRebindMalformed
	}
	if len(token) > 8192 || !isASCII(token) || strings.Count(token, ".") != 2 {
		return nil, ErrRebindMalformed
	}
	parts := strings.Split(token, ".")
	header, err := strictJSONObjectB64(parts[0])
	if err != nil || len(header) != 3 || header["typ"] != OwnerRebindType || header["alg"] != "ES256" {
		return nil, ErrRebindMalformed
	}
	claims, err := strictJSONObjectB64(parts[1])
	if err != nil || len(claims) != len(ownerRebindClaimNames) {
		return nil, ErrRebindMalformed
	}
	str := map[string]string{}
	nums := map[string]int64{}
	for _, name := range ownerRebindClaimNames {
		v, ok := claims[name]
		if !ok {
			return nil, ErrRebindMalformed
		}
		switch name {
		case "iat", "nbf", "exp", "revision":
			n, ok := claimInt(v)
			if !ok {
				return nil, ErrRebindMalformed
			}
			nums[name] = n
		default:
			s, ok := v.(string)
			if !ok {
				return nil, ErrRebindMalformed
			}
			str[name] = s
		}
	}
	sig, err := unb64(parts[2])
	if err != nil || len(sig) != 64 {
		return nil, ErrRebindMalformed
	}
	out := &OwnerRebind{RebindID: str["rebind_id"], Nonce: str["jti"], Revision: nums["revision"], IssuedAt: nums["iat"], Expires: nums["exp"], Reason: str["reason"],
		From: Binding{OwnerID: str["from_owner_id"], OrderID: str["from_order_id"], LicenseID: str["from_license_id"], InstanceID: str["instance_id"]},
		To:   Binding{OwnerID: str["owner_id"], OrderID: str["order_id"], LicenseID: str["license_id"], InstanceID: str["instance_id"]}}
	if !Identifier(out.RebindID) || !Identifier(out.Nonce) || !validRebindReason(out.Reason) || !ValidBinding(&out.To) || !ValidBinding(&out.From) || nums["nbf"] != out.IssuedAt {
		return nil, ErrRebindMalformed
	}
	kid, _ := header["kid"].(string)
	pub, ok := trust.keys[kid]
	if !ok || str["iss"] != trust.Issuer || str["aud"] != OwnerRebindAudience {
		return nil, ErrRebindIssuer
	}
	if str["sub"] != current.InstanceID || out.To.InstanceID != current.InstanceID {
		return nil, ErrRebindInstance
	}
	if out.From != *current || out.To.OwnerID == current.OwnerID {
		return nil, ErrRebindBinding
	}
	if out.Revision <= lastRevision {
		return nil, ErrRebindStale
	}
	if out.IssuedAt > now || now >= out.Expires || out.Expires-out.IssuedAt > OwnerRebindMaxTTL {
		return nil, ErrRebindExpired
	}
	if seen != nil && seen(out.Nonce) {
		return nil, ErrRebindReplay
	}
	r := new(big.Int).SetBytes(sig[:32])
	s := new(big.Int).SetBytes(sig[32:])
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if !ecdsa.Verify(pub, digest[:], r, s) {
		return nil, ErrRebindSignature
	}
	out.SignatureVerified = true
	return out, nil
}
