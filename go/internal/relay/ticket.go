// Package relay is an OpenWises route relay (speed plan, batch 2b). Sharer
// nodes dial OUT to it and park idle "legs"; a Desktop client connects with the
// same one-time channel link it would use on the node's own site, the relay
// hands that link down an idle leg, the node checks it exactly as its own
// /market/channel does (signature, seat, nonce) and dials its local sshd, and
// the relay then only splices bytes. The relay never authenticates users and
// never sees SSH plaintext; it holds no seat data. Per-IP limits exist only as
// abuse protection, never for authentication or user decisions.
package relay

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

// Ticket lets one node park legs on one relay until Exp (centre-signed).
type Ticket struct {
	Node  string `json:"node"`
	Relay string `json:"relay"`
	Exp   int64  `json:"exp"`
}

// MaxTicketTTL bounds how far in the future a ticket may expire.
const MaxTicketTTL = 2 * time.Hour

var ErrTicket = errors.New("relay: bad leg ticket")

// Verifier checks the signature part of a ticket.
type Verifier interface {
	verify(msg, sig []byte) bool
}

// Ed25519Verifier: production (the centre's public key from enrolment).
type Ed25519Verifier struct{ Pub ed25519.PublicKey }

func (v Ed25519Verifier) verify(msg, sig []byte) bool {
	return len(v.Pub) == ed25519.PublicKeySize && ed25519.Verify(v.Pub, msg, sig)
}

// HMACVerifier: test relays only (a key file shared with the test node).
type HMACVerifier struct{ Key []byte }

func (v HMACVerifier) verify(msg, sig []byte) bool {
	if len(v.Key) < 32 {
		return false
	}
	m := hmac.New(sha256.New, v.Key)
	m.Write(msg)
	return hmac.Equal(m.Sum(nil), sig)
}

var b64 = base64.RawURLEncoding

func encode(t Ticket, sign func([]byte) []byte) string {
	body, _ := json.Marshal(t)
	return b64.EncodeToString(body) + "." + b64.EncodeToString(sign(body))
}

// SignEd25519 makes a ticket (the centre does this; also used in tests).
func SignEd25519(priv ed25519.PrivateKey, t Ticket) string {
	return encode(t, func(b []byte) []byte { return ed25519.Sign(priv, b) })
}

// SignHMAC makes a test ticket.
func SignHMAC(key []byte, t Ticket) string {
	return encode(t, func(b []byte) []byte { m := hmac.New(sha256.New, key); m.Write(b); return m.Sum(nil) })
}

// VerifyTicket checks signature, node, relay and expiry.
func VerifyTicket(v Verifier, token, node, relayID string, now time.Time) error {
	body, sig, ok := strings.Cut(token, ".")
	if !ok || v == nil {
		return ErrTicket
	}
	b, err1 := b64.DecodeString(body)
	s, err2 := b64.DecodeString(sig)
	if err1 != nil || err2 != nil || !v.verify(b, s) {
		return ErrTicket
	}
	var t Ticket
	if json.Unmarshal(b, &t) != nil || t.Node != node || t.Relay != relayID {
		return ErrTicket
	}
	if t.Exp <= now.Unix() || t.Exp > now.Add(MaxTicketTTL).Unix() {
		return ErrTicket
	}
	return nil
}
