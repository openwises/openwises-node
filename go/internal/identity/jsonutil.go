package identity

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
)

// B64 ports desktop_dpop.b64: base64url without padding.
func B64(raw []byte) string { return base64.RawURLEncoding.EncodeToString(raw) }

var b64Alphabet = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

// Unb64 ports desktop_dpop.unb64: alphabet-checked, canonical (re-encoding
// must reproduce the input exactly, so no padding and no wasted bits).
// Every failure is a *ProofError, as in Python.
func Unb64(value string) ([]byte, error) {
	if !b64Alphabet.MatchString(value) {
		return nil, NewProofError()
	}
	raw, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil {
		return nil, NewProofError()
	}
	if B64(raw) != value {
		return nil, NewProofError()
	}
	return raw, nil
}

// ParseStrictJSON parses JSON the way desktop_dpop._json does: duplicate
// object keys are rejected and numbers keep their literal form
// (json.Number) so integer-type checks match Python's json module, where
// "1.0" is a float and never an int.
func ParseStrictJSON(data []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	v, err := parseStrictValue(dec)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("trailing data after JSON value")
	}
	return v, nil
}

func parseStrictValue(dec *json.Decoder) (any, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	delim, isDelim := tok.(json.Delim)
	if !isDelim {
		return tok, nil // string, json.Number, bool or nil
	}
	switch delim {
	case '{':
		obj := make(map[string]any)
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return nil, err
			}
			key, ok := keyTok.(string)
			if !ok {
				return nil, errors.New("non-string object key")
			}
			if _, dup := obj[key]; dup {
				return nil, errors.New("duplicate object key")
			}
			val, err := parseStrictValue(dec)
			if err != nil {
				return nil, err
			}
			obj[key] = val
		}
		if _, err := dec.Token(); err != nil { // consume '}'
			return nil, err
		}
		return obj, nil
	case '[':
		arr := []any{}
		for dec.More() {
			val, err := parseStrictValue(dec)
			if err != nil {
				return nil, err
			}
			arr = append(arr, val)
		}
		if _, err := dec.Token(); err != nil { // consume ']'
			return nil, err
		}
		return arr, nil
	}
	return nil, fmt.Errorf("unexpected delimiter %q", delim)
}

// strictObjectB64 decodes one JWT segment the way desktop_dpop._json does:
// strict base64url, strict JSON, top level must be an object. Every
// failure is a *ProofError.
func strictObjectB64(segment string) (map[string]any, error) {
	raw, err := Unb64(segment)
	if err != nil {
		return nil, err
	}
	v, err := ParseStrictJSON(raw)
	if err != nil {
		return nil, NewProofError()
	}
	obj, ok := v.(map[string]any)
	if !ok {
		return nil, NewProofError()
	}
	return obj, nil
}

// unb64Lenient decodes a JWT signature segment the way PyJWT's
// base64url_decode does (padding added as needed, no canonical-form
// requirement). It is used ONLY for the signature segment, whose decoded
// length and ECDSA validity are checked by the caller; header and claim
// segments go through the strict Unb64 via _json, as in Python.
func unb64Lenient(value string) ([]byte, error) {
	trimmed := value
	for strings.HasSuffix(trimmed, "=") {
		trimmed = trimmed[:len(trimmed)-1]
	}
	return base64.RawURLEncoding.DecodeString(trimmed)
}

var integerSyntax = regexp.MustCompile(`^-?[0-9]+$`)

// strictInt enforces Python's "type(v) is int" on a parsed JSON value: the
// literal must be a bare integer (no fraction/exponent, no bool). Values
// outside int64 are reported as not-an-int; every caller treats that as a
// rejection, matching Python's downstream window/comparison failures for
// such magnitudes.
func strictInt(v any) (int64, bool) {
	num, ok := v.(json.Number)
	if !ok || !integerSyntax.MatchString(num.String()) {
		return 0, false
	}
	n, err := strconv.ParseInt(num.String(), 10, 64)
	if err != nil {
		return 0, false
	}
	return n, true
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] > 0x7f {
			return false
		}
	}
	return true
}

// pyJSONString renders a string exactly like Python's
// json.dumps(s, ensure_ascii=True): the characters ", \, the short
// escapes \n \r \t \b \f, other control characters as \u00xx, and every
// non-ASCII code point as \uXXXX (with surrogate pairs above U+FFFF).
// HMAC framings and stored JSON in the Python implementation depend on
// these exact bytes.
func pyJSONString(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		default:
			switch {
			case r < 0x20 || (r >= 0x7f && r <= 0xffff):
				fmt.Fprintf(&b, `\u%04x`, r)
			case r > 0xffff:
				r -= 0x10000
				fmt.Fprintf(&b, `\u%04x\u%04x`, 0xd800+(r>>10), 0xdc00+(r&0x3ff))
			default:
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
	return b.String()
}

// pyJSONValue renders the small JSON value set the identity framings use
// (strings, integers, bools, nil, arrays and insertion-ordered objects via
// []pyPair). With compact=true the separators are Python's (",", ":")
// form; otherwise the json.dumps defaults (", ", ": ").
func pyJSONValue(v any, compact bool) string {
	switch t := v.(type) {
	case string:
		return pyJSONString(t)
	case int64:
		return strconv.FormatInt(t, 10)
	case int:
		return strconv.Itoa(t)
	case bool:
		if t {
			return "true"
		}
		return "false"
	case nil:
		return "null"
	case []any:
		parts := make([]string, len(t))
		for i, item := range t {
			parts[i] = pyJSONValue(item, compact)
		}
		return "[" + strings.Join(parts, pySep(compact, ",")) + "]"
	case []string:
		parts := make([]string, len(t))
		for i, item := range t {
			parts[i] = pyJSONString(item)
		}
		return "[" + strings.Join(parts, pySep(compact, ",")) + "]"
	case []pyPair:
		parts := make([]string, len(t))
		for i, p := range t {
			parts[i] = pyJSONString(p.key) + pySep(compact, ":") + pyJSONValue(p.value, compact)
		}
		return "{" + strings.Join(parts, pySep(compact, ",")) + "}"
	}
	return "null"
}

type pyPair struct {
	key   string
	value any
}

func pySep(compact bool, kind string) string {
	if compact {
		return kind
	}
	return kind + " "
}

// pyCompactArray renders json.dumps(list(items), separators=(",", ":")):
// the framing used for nonce MAC contexts, rate-limit buckets and consent
// digests, whose bytes feed HMAC/SHA-256 and must match Python exactly.
func pyCompactArray(items ...any) string {
	return pyJSONValue([]any(items), true)
}
