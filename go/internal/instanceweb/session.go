package instanceweb

import (
	"bytes"
	"compress/zlib"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"strings"
)

// Session cookie compatibility with the Python instance.
//
// web.py signs the apl_session cookie with
//
//	URLSafeTimedSerializer(secret_file(session.secret).hex(), salt="session")
//
// (itsdangerous 2.2). This file is a byte-level port of that serializer so
// a Python->Go flip keeps every signed-in user signed in, and a rollback
// to Python keeps the cookies Go issued:
//
//   - payload: compact JSON (separators ",", ":", ensure_ascii=False),
//     zlib-compressed only when that is at least 2 bytes shorter, then
//     URL-safe base64 without padding; a compressed payload gets a "."
//     prefix.
//   - timestamp: int(time.time()) as big-endian bytes with leading zero
//     bytes stripped, URL-safe base64 without padding.
//   - signature: HMAC-SHA1 over "payload.timestamp" with the key
//     sha1(salt + "signer" + secret) ("django-concat" derivation), URL-safe
//     base64 without padding.
//
// The secret is the lowercase hex text of the session.secret file bytes,
// exactly as Python passes it.
//
// Uncompressed cookies are byte-identical to Python's for the same payload
// and second. Compressed payloads decode both ways, but Go's zlib stream
// is not guaranteed byte-identical to CPython's zlib.

// ErrBadSignature covers every rejected cookie (bad signature, malformed
// payload, expired or future timestamp), matching itsdangerous'
// BadSignature family that web.py catches as a whole.
var ErrBadSignature = errors.New("instanceweb: bad signature")

// Signer is the itsdangerous URLSafeTimedSerializer equivalent.
type Signer struct {
	key []byte
}

// NewSigner derives the signing key from the raw session.secret bytes.
func NewSigner(secretFileBytes []byte, salt string) *Signer {
	secret := hex.EncodeToString(secretFileBytes)
	h := sha1.New()
	h.Write([]byte(salt))
	h.Write([]byte("signer"))
	h.Write([]byte(secret))
	return &Signer{key: h.Sum(nil)}
}

func b64enc(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// b64dec mirrors itsdangerous.base64_decode: re-pad, then urlsafe decode.
func b64dec(s string) ([]byte, error) {
	s = s + strings.Repeat("=", (4-len(s)%4)%4)
	return base64.URLEncoding.DecodeString(s)
}

func (s *Signer) mac(value string) []byte {
	m := hmac.New(sha1.New, s.key)
	m.Write([]byte(value))
	return m.Sum(nil)
}

func (s *Signer) signature(value string) string { return b64enc(s.mac(value)) }

func intToBytes(n int64) []byte {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], uint64(n))
	return bytes.TrimLeft(buf[:], "\x00")
}

// Dumps serializes obj (an *OMap or any value accepted by pyJSON) signed at
// unix time now.
func (s *Signer) Dumps(obj any, now int64) (string, error) {
	raw, err := pyJSON(obj, false)
	if err != nil {
		return "", err
	}
	var zb bytes.Buffer
	w := zlib.NewWriter(&zb)
	w.Write(raw)
	w.Close()
	payload := b64enc(raw)
	if zb.Len() < len(raw)-1 {
		payload = "." + b64enc(zb.Bytes())
	}
	value := payload + "." + b64enc(intToBytes(now))
	return value + "." + s.signature(value), nil
}

// Loads verifies and decodes a cookie. maxAge < 0 disables the age check.
func (s *Signer) Loads(cookie string, maxAge int64, now int64) (any, error) {
	i := strings.LastIndexByte(cookie, '.')
	if i < 0 {
		return nil, ErrBadSignature
	}
	value, sig := cookie[:i], cookie[i+1:]
	// itsdangerous verify_signature: base64-decode the presented signature
	// and compare it to the HMAC in constant time.
	got, err := b64dec(sig)
	if err != nil || !hmac.Equal(got, s.mac(value)) {
		return nil, ErrBadSignature
	}
	j := strings.LastIndexByte(value, '.')
	if j < 0 {
		return nil, ErrBadSignature
	}
	payload, tsText := value[:j], value[j+1:]
	tsBytes, err := b64dec(tsText)
	if err != nil || len(tsBytes) > 8 {
		return nil, ErrBadSignature
	}
	var ts int64
	for _, b := range tsBytes {
		ts = ts<<8 | int64(b)
	}
	if maxAge >= 0 {
		age := now - ts
		if age > maxAge || age < 0 {
			return nil, ErrBadSignature
		}
	}
	compressed := strings.HasPrefix(payload, ".")
	if compressed {
		payload = payload[1:]
	}
	data, err := b64dec(payload)
	if err != nil {
		return nil, ErrBadSignature
	}
	if compressed {
		r, err := zlib.NewReader(bytes.NewReader(data))
		if err != nil {
			return nil, ErrBadSignature
		}
		data, err = io.ReadAll(io.LimitReader(r, 1<<20))
		if err != nil {
			return nil, ErrBadSignature
		}
	}
	v, err := parsePyJSON(data)
	if err != nil {
		return nil, ErrBadSignature
	}
	return v, nil
}
