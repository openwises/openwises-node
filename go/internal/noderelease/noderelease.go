// Package noderelease verifies the signed node release feed
// (https://openwises.com/install/latest.json, owner 2026-11-14 「做自动更新」).
//
// The release build signs one canonical message with the node release
// key (ed25519; separate from the desktop update key):
//
//	openwises-node-release-v1\n<version>\n<installer_sha256>\n
//
// and puts it into latest.json as
//
//	"signature":{"alg":"ed25519","key_id":"<16 hex>","sig":"<base64>"}
//
// The installer sha256 pins node.sh, and node.sh pins the bundle hashes,
// so the one signature covers everything a node runs. node.sh verifies the
// same message against the same public key (pinned in both places).
package noderelease

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
)

// PinnedKey is the node release public key (SubjectPublicKeyInfo, base64
// DER). Test builds replace it with
// -ldflags "-X openwises/platform/internal/noderelease.PinnedKey=<b64>".
var PinnedKey = "MCowBQYDK2VwAyEAD04tHJQ/KkPH/U6leRTfQSkGRN8czYpaYJj3c5Y+60Y="

// MessagePrefix starts every signed message.
const MessagePrefix = "openwises-node-release-v1\n"

var (
	versionRe = regexp.MustCompile(`^[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,6}$`)
	shaRe     = regexp.MustCompile(`^[0-9a-f]{64}$`)
	// ErrInvalid is every refused feed.
	ErrInvalid = errors.New("node release feed refused")
)

// ValidVersion reports whether v is N.N.N.
func ValidVersion(v string) bool { return versionRe.MatchString(v) }

// Message is the signed message of one release.
func Message(version, installerSHA string) []byte {
	return []byte(MessagePrefix + version + "\n" + installerSHA + "\n")
}

// PublicKey decodes a base64 SubjectPublicKeyInfo ed25519 key.
func PublicKey(spki string) (ed25519.PublicKey, error) {
	der, err := base64.StdEncoding.DecodeString(spki)
	if err != nil {
		return nil, ErrInvalid
	}
	k, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, ErrInvalid
	}
	pub, ok := k.(ed25519.PublicKey)
	if !ok {
		return nil, ErrInvalid
	}
	return pub, nil
}

// KeyID is the first 16 hex of sha256(SPKI DER).
func KeyID(spki string) string {
	der, _ := base64.StdEncoding.DecodeString(spki)
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:8])
}

// Release is a verified feed.
type Release struct {
	Version         string
	InstallerSHA256 string
}

// Verify checks a latest.json document against the pinned key.
func Verify(raw []byte) (*Release, error) { return VerifyWith(raw, PinnedKey) }

// VerifyWith checks a latest.json document against spki.
func VerifyWith(raw []byte, spki string) (*Release, error) {
	pub, err := PublicKey(spki)
	if err != nil {
		return nil, err
	}
	var doc struct {
		SchemaVersion   int    `json:"schema_version"`
		Version         string `json:"version"`
		InstallerSHA256 string `json:"installer_sha256"`
		Signature       *struct {
			Alg   string `json:"alg"`
			KeyID string `json:"key_id"`
			Sig   string `json:"sig"`
		} `json:"signature"`
	}
	if len(raw) > 1<<20 || json.Unmarshal(raw, &doc) != nil || doc.SchemaVersion != 1 || doc.Signature == nil {
		return nil, ErrInvalid
	}
	if !ValidVersion(doc.Version) || !shaRe.MatchString(doc.InstallerSHA256) || doc.Signature.Alg != "ed25519" || doc.Signature.KeyID != KeyID(spki) {
		return nil, ErrInvalid
	}
	sig, err := base64.StdEncoding.DecodeString(doc.Signature.Sig)
	if err != nil || len(sig) != ed25519.SignatureSize || !ed25519.Verify(pub, Message(doc.Version, doc.InstallerSHA256), sig) {
		return nil, ErrInvalid
	}
	return &Release{Version: doc.Version, InstallerSHA256: doc.InstallerSHA256}, nil
}

// Newer reports whether version a is newer than b (both N.N.N).
func Newer(a, b string) bool {
	pa, pb := parts(a), parts(b)
	for i := 0; i < 3; i++ {
		if pa[i] != pb[i] {
			return pa[i] > pb[i]
		}
	}
	return false
}

func parts(v string) [3]int {
	var out [3]int
	i := 0
	for _, c := range v {
		if c == '.' {
			i++
			if i > 2 {
				break
			}
			continue
		}
		if c >= '0' && c <= '9' {
			out[i] = out[i]*10 + int(c-'0')
		}
	}
	return out
}
