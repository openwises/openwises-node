package upstreamauth

import (
	"bytes"
	"math"
	"strconv"
	"strings"
	"unicode/utf16"
)

// AuthError is the source upstream_auth.AuthError: a fixed, operator-safe
// message. Raw native errors, identities and credentials never enter it.
type AuthError struct{ Msg string }

func (e *AuthError) Error() string { return e.Msg }

func authErr(msg string) error { return &AuthError{msg} }

// PyError is a non-AuthError Python exception the source lets propagate
// (TypeError, KeyError, AttributeError, CookieError, JSONDecodeError, ...).
// Only the class name is kept; callers must treat it as an internal failure.
type PyError struct{ Type string }

func (e *PyError) Error() string { return "upstreamauth: " + e.Type }

func typeError() error      { return &PyError{"TypeError"} }
func keyError() error       { return &PyError{"KeyError"} }
func attributeError() error { return &PyError{"AttributeError"} }

// ErrorClass returns the Python exception class name for err (fixtures).
func ErrorClass(err error) string {
	switch e := err.(type) {
	case *AuthError:
		return "AuthError"
	case *PyError:
		return e.Type
	}
	return ""
}

// MaxJSONDepth is the nesting depth at which the source's C JSON scanner
// raises RecursionError (CPython 3.13 C recursion limit; measured by the
// fixture generator, context-dependent by a few frames).
var MaxJSONDepth = 9998

// LoadsBytes is Python json.loads(raw) for a bytes body: detect_encoding,
// decode with 'surrogatepass', then the strict scanner.
func LoadsBytes(raw []byte) (any, error) {
	text, err := decodeJSONBytes(raw)
	if err != nil {
		return nil, err
	}
	return loadsText(text)
}

func decodeJSONBytes(b []byte) (string, error) {
	switch {
	case bytes.HasPrefix(b, []byte{0, 0, 0xFE, 0xFF}):
		return decodeUTF32(b[4:], true)
	case bytes.HasPrefix(b, []byte{0xFF, 0xFE, 0, 0}):
		return decodeUTF32(b[4:], false)
	case bytes.HasPrefix(b, []byte{0xFE, 0xFF}):
		return decodeUTF16(b[2:], true)
	case bytes.HasPrefix(b, []byte{0xFF, 0xFE}):
		return decodeUTF16(b[2:], false)
	case bytes.HasPrefix(b, []byte{0xEF, 0xBB, 0xBF}):
		return decodeUTF8(b[3:])
	}
	if len(b) >= 4 {
		if b[0] == 0 {
			if b[1] != 0 {
				return decodeUTF16(b, true)
			}
			return decodeUTF32(b, true)
		}
		if b[1] == 0 {
			if b[2] != 0 || b[3] != 0 {
				return decodeUTF16(b, false)
			}
			return decodeUTF32(b, false)
		}
	} else if len(b) == 2 {
		if b[0] == 0 {
			return decodeUTF16(b, true)
		}
		if b[1] == 0 {
			return decodeUTF16(b, false)
		}
	}
	return decodeUTF8(b)
}

// decodeUTF8 validates UTF-8 allowing encoded surrogates (surrogatepass);
// the string keeps them as WTF-8.
func decodeUTF8(b []byte) (string, error) {
	for i := 0; i < len(b); {
		c := b[i]
		switch {
		case c < 0x80:
			i++
			continue
		case c >= 0xC2 && c <= 0xDF:
			if i+1 < len(b) && cont(b[i+1]) {
				i += 2
				continue
			}
		case c >= 0xE0 && c <= 0xEF:
			lo, hi := byte(0x80), byte(0xBF)
			if c == 0xE0 {
				lo = 0xA0
			}
			if i+2 < len(b) && b[i+1] >= lo && b[i+1] <= hi && cont(b[i+2]) {
				i += 3
				continue
			}
		case c >= 0xF0 && c <= 0xF4:
			lo, hi := byte(0x80), byte(0xBF)
			if c == 0xF0 {
				lo = 0x90
			} else if c == 0xF4 {
				hi = 0x8F
			}
			if i+3 < len(b) && b[i+1] >= lo && b[i+1] <= hi && cont(b[i+2]) && cont(b[i+3]) {
				i += 4
				continue
			}
		}
		return "", &PyError{"UnicodeDecodeError"}
	}
	return string(b), nil
}

func cont(c byte) bool { return c >= 0x80 && c <= 0xBF }

func decodeUTF16(b []byte, be bool) (string, error) {
	if len(b)%2 != 0 {
		return "", &PyError{"UnicodeDecodeError"}
	}
	u := make([]uint16, len(b)/2)
	for i := range u {
		if be {
			u[i] = uint16(b[2*i])<<8 | uint16(b[2*i+1])
		} else {
			u[i] = uint16(b[2*i+1])<<8 | uint16(b[2*i])
		}
	}
	rs := make([]rune, 0, len(u))
	for i := 0; i < len(u); i++ {
		c := rune(u[i])
		if utf16.IsSurrogate(c) && c < 0xDC00 && i+1 < len(u) && u[i+1] >= 0xDC00 && u[i+1] <= 0xDFFF {
			rs = append(rs, utf16.DecodeRune(c, rune(u[i+1])))
			i++
			continue
		}
		rs = append(rs, c) // surrogatepass keeps lone surrogates
	}
	return fromRunes(rs), nil
}

func decodeUTF32(b []byte, be bool) (string, error) {
	if len(b)%4 != 0 {
		return "", &PyError{"UnicodeDecodeError"}
	}
	rs := make([]rune, 0, len(b)/4)
	for i := 0; i < len(b); i += 4 {
		var c uint32
		if be {
			c = uint32(b[i])<<24 | uint32(b[i+1])<<16 | uint32(b[i+2])<<8 | uint32(b[i+3])
		} else {
			c = uint32(b[i+3])<<24 | uint32(b[i+2])<<16 | uint32(b[i+1])<<8 | uint32(b[i])
		}
		if c > 0x10FFFF {
			return "", &PyError{"UnicodeDecodeError"}
		}
		rs = append(rs, rune(c))
	}
	return fromRunes(rs), nil
}

// Loads is Python json.loads(text) for a str (rejects a leading BOM).
func Loads(text string) (any, error) {
	if strings.HasPrefix(text, "\uFEFF") {
		return nil, decodeErr()
	}
	return loadsText(text)
}

func decodeErr() error { return &PyError{"JSONDecodeError"} }

type scanner struct {
	s     []rune
	depth int
}

func loadsText(text string) (any, error) {
	sc := &scanner{s: runes(text)}
	i := sc.ws(0)
	v, i, err := sc.value(i)
	if err != nil {
		return nil, err
	}
	i = sc.ws(i)
	if i != len(sc.s) {
		return nil, decodeErr()
	}
	return v, nil
}

func (sc *scanner) ws(i int) int {
	for i < len(sc.s) {
		switch sc.s[i] {
		case ' ', '\t', '\n', '\r':
			i++
		default:
			return i
		}
	}
	return i
}

func (sc *scanner) lit(i int, w string) bool {
	if i+len(w) > len(sc.s) {
		return false
	}
	for k := 0; k < len(w); k++ {
		if sc.s[i+k] != rune(w[k]) {
			return false
		}
	}
	return true
}

func (sc *scanner) value(i int) (any, int, error) {
	if i >= len(sc.s) {
		return nil, i, decodeErr()
	}
	switch c := sc.s[i]; {
	case c == '"':
		return sc.str(i + 1)
	case c == '{':
		return sc.object(i + 1)
	case c == '[':
		return sc.array(i + 1)
	case c == 'n' && sc.lit(i, "null"):
		return nil, i + 4, nil
	case c == 't' && sc.lit(i, "true"):
		return true, i + 4, nil
	case c == 'f' && sc.lit(i, "false"):
		return false, i + 5, nil
	case c == 'N' && sc.lit(i, "NaN"):
		return math.NaN(), i + 3, nil
	case c == 'I' && sc.lit(i, "Infinity"):
		return math.Inf(1), i + 8, nil
	case c == '-' && sc.lit(i, "-Infinity"):
		return math.Inf(-1), i + 9, nil
	}
	return sc.number(i)
}

func digit(r rune) bool { return r >= '0' && r <= '9' }

func (sc *scanner) number(i int) (any, int, error) {
	s, start := sc.s, i
	if i < len(s) && s[i] == '-' {
		i++
	}
	switch {
	case i < len(s) && s[i] == '0':
		i++
	case i < len(s) && s[i] >= '1' && s[i] <= '9':
		for i < len(s) && digit(s[i]) {
			i++
		}
	default:
		return nil, start, decodeErr()
	}
	intEnd := i
	isFloat := false
	if i+1 < len(s) && s[i] == '.' && digit(s[i+1]) {
		i += 2
		for i < len(s) && digit(s[i]) {
			i++
		}
		isFloat = true
	}
	if i < len(s) && (s[i] == 'e' || s[i] == 'E') {
		j := i + 1
		if j < len(s) && (s[j] == '+' || s[j] == '-') {
			j++
		}
		if j < len(s) && digit(s[j]) {
			for j < len(s) && digit(s[j]) {
				j++
			}
			i = j
			isFloat = true
		}
	}
	text := string(s[start:i])
	if isFloat {
		f, err := strconv.ParseFloat(text, 64)
		if err != nil {
			if ne, ok := err.(*strconv.NumError); !ok || ne.Err != strconv.ErrRange {
				return nil, start, decodeErr()
			}
		}
		return f, i, nil
	}
	digits := string(s[start:intEnd])
	neg := strings.HasPrefix(digits, "-")
	mag := strings.TrimPrefix(digits, "-")
	if len(mag) > 4300 {
		return nil, start, &PyError{"ValueError"}
	}
	if neg && mag == "0" {
		digits = "0"
	}
	return Int{digits}, i, nil
}

func (sc *scanner) enter() error {
	sc.depth++
	if sc.depth > MaxJSONDepth {
		return &PyError{"RecursionError"}
	}
	return nil
}

func (sc *scanner) object(i int) (any, int, error) {
	if err := sc.enter(); err != nil {
		return nil, i, err
	}
	defer func() { sc.depth-- }()
	o := NewObject()
	s := sc.s
	i = sc.ws(i)
	if i < len(s) && s[i] == '}' {
		return o, i + 1, nil
	}
	for {
		if i >= len(s) || s[i] != '"' {
			return nil, i, decodeErr()
		}
		k, j, err := sc.str(i + 1)
		if err != nil {
			return nil, j, err
		}
		i = sc.ws(j)
		if i >= len(s) || s[i] != ':' {
			return nil, i, decodeErr()
		}
		i = sc.ws(i + 1)
		v, j, err := sc.value(i)
		if err != nil {
			return nil, j, err
		}
		o.Set(k.(string), v)
		i = sc.ws(j)
		if i < len(s) && s[i] == '}' {
			return o, i + 1, nil
		}
		if i >= len(s) || s[i] != ',' {
			return nil, i, decodeErr()
		}
		i = sc.ws(i + 1)
	}
}

func (sc *scanner) array(i int) (any, int, error) {
	if err := sc.enter(); err != nil {
		return nil, i, err
	}
	defer func() { sc.depth-- }()
	out := []any{}
	s := sc.s
	i = sc.ws(i)
	if i < len(s) && s[i] == ']' {
		return out, i + 1, nil
	}
	for {
		v, j, err := sc.value(i)
		if err != nil {
			return nil, j, err
		}
		out = append(out, v)
		i = sc.ws(j)
		if i < len(s) && s[i] == ']' {
			return out, i + 1, nil
		}
		if i >= len(s) || s[i] != ',' {
			return nil, i, decodeErr()
		}
		i = sc.ws(i + 1)
	}
}

func hexval(rs []rune) (rune, bool) {
	var v rune
	for _, r := range rs {
		switch {
		case r >= '0' && r <= '9':
			v = v<<4 | (r - '0')
		case r >= 'a' && r <= 'f':
			v = v<<4 | (r - 'a' + 10)
		case r >= 'A' && r <= 'F':
			v = v<<4 | (r - 'A' + 10)
		default:
			return 0, false
		}
	}
	return v, true
}

func (sc *scanner) str(i int) (any, int, error) {
	s := sc.s
	var out []rune
	for {
		if i >= len(s) {
			return nil, i, decodeErr()
		}
		c := s[i]
		switch {
		case c == '"':
			return fromRunes(out), i + 1, nil
		case c < 0x20:
			return nil, i, decodeErr()
		case c != '\\':
			out = append(out, c)
			i++
			continue
		}
		i++
		if i >= len(s) {
			return nil, i, decodeErr()
		}
		esc := s[i]
		i++
		switch esc {
		case '"', '\\', '/':
			out = append(out, esc)
		case 'b':
			out = append(out, '\b')
		case 'f':
			out = append(out, '\f')
		case 'n':
			out = append(out, '\n')
		case 'r':
			out = append(out, '\r')
		case 't':
			out = append(out, '\t')
		case 'u':
			if i+4 > len(s) {
				return nil, i, decodeErr()
			}
			u, ok := hexval(s[i : i+4])
			if !ok {
				return nil, i, decodeErr()
			}
			i += 4
			if u >= 0xD800 && u <= 0xDBFF && i+6 <= len(s) && s[i] == '\\' && s[i+1] == 'u' {
				u2, ok := hexval(s[i+2 : i+6])
				if !ok {
					return nil, i, decodeErr()
				}
				if u2 >= 0xDC00 && u2 <= 0xDFFF {
					u = 0x10000 + ((u - 0xD800) << 10) | (u2 - 0xDC00)
					i += 6
				}
			}
			out = append(out, u)
		default:
			return nil, i, decodeErr()
		}
	}
}
