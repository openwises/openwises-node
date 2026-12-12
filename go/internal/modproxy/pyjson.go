package modproxy

// Port of json.loads(body_bytes, object_pairs_hook=_unique_json_object,
// parse_constant=_reject_json_constant) as used by modproxy._generation_payload.
//
// Decoded strings are WTF-8: valid UTF-8 except that a lone surrogate
// (which a Python str can hold, from "\udXXX" escapes or surrogatepass
// decoding) is kept as its 3-byte generalized UTF-8 form. Such a string is
// therefore never valid UTF-8, which is exactly what validate_model and the
// sqlite/crypto encoders reject in the source.

import (
	"errors"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// ErrJSON is any json.loads failure (JSONDecodeError, ValueError from the
// hooks, UnicodeDecodeError, RecursionError, int digit limit).
var ErrJSON = errors.New("modproxy: invalid JSON")

// maxJSONDepth approximates CPython 3.13's C recursion guard in the json
// scanner: depth 9998 decodes at top level and 9994 inside asyncio in the
// reference interpreter; 20000 fails. The exact threshold depends on the
// interpreter stack in use, so this boundary is approximate (documented gap).
const maxJSONDepth = 9990

// maxIntDigits is sys.int_info.default_max_str_digits.
const maxIntDigits = 4300

// Number is a JSON number: Int (Python int, Text is its decimal string) or
// Float (Python float, F; 1e400 is +Inf as in Python).
type Number struct {
	Text  string
	Float bool
	F     float64
}

// IsZero is Python falsiness of the number.
func (n Number) IsZero() bool {
	if n.Float {
		return n.F == 0
	}
	return strings.Trim(n.Text, "-0") == ""
}

// Object is a JSON object with its insertion-ordered unique keys.
type Object struct {
	Keys []string
	Vals []any
}

// Get returns the value for key.
func (o *Object) Get(k string) (any, bool) {
	for i, kk := range o.Keys {
		if kk == k {
			return o.Vals[i], true
		}
	}
	return nil, false
}

// Has reports key presence.
func (o *Object) Has(k string) bool { _, ok := o.Get(k); return ok }

func appendWTF8(b []byte, r rune) []byte {
	if isSurrogate(r) {
		return append(b, byte(0xE0|(r>>12)), byte(0x80|((r>>6)&0x3F)), byte(0x80|(r&0x3F)))
	}
	return utf8.AppendRune(b, r)
}

func wtf8(rs []rune) string {
	b := make([]byte, 0, len(rs))
	for _, r := range rs {
		b = appendWTF8(b, r)
	}
	return string(b)
}

// runesWTF8 decodes UTF-8 or WTF-8 (lone surrogates) into code points.
func runesWTF8(s string) ([]rune, bool) {
	out := make([]rune, 0, len(s))
	for i := 0; i < len(s); {
		c := s[i]
		if c == 0xED && i+2 < len(s) && s[i+1] >= 0xA0 && s[i+1] <= 0xBF && s[i+2]&0xC0 == 0x80 {
			out = append(out, rune(c&0x0F)<<12|rune(s[i+1]&0x3F)<<6|rune(s[i+2]&0x3F))
			i += 3
			continue
		}
		r, n := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && n <= 1 {
			return nil, false
		}
		out = append(out, r)
		i += n
	}
	return out, true
}

// pyStrLen is len() of a WTF-8 string in code points.
func pyStrLen(s string) int {
	rs, _ := runesWTF8(s)
	return len(rs)
}

// pyPrefix is s[:n] in code points.
func pyPrefix(s string, n int) string {
	rs, _ := runesWTF8(s)
	if len(rs) <= n {
		return s
	}
	return wtf8(rs[:n])
}

// decodeBody is json.detect_encoding + bytes.decode(enc, "surrogatepass").
func decodeBody(b []byte) ([]rune, bool) {
	has := func(p ...byte) bool { return len(b) >= len(p) && string(b[:len(p)]) == string(p) }
	enc := "utf-8"
	switch {
	case has(0x00, 0x00, 0xFE, 0xFF) || has(0xFF, 0xFE, 0x00, 0x00):
		enc = "utf-32"
	case has(0xFE, 0xFF) || has(0xFF, 0xFE):
		enc = "utf-16"
	case has(0xEF, 0xBB, 0xBF):
		enc = "utf-8-sig"
	case len(b) >= 4:
		if b[0] == 0 {
			if b[1] != 0 {
				enc = "utf-16-be"
			} else {
				enc = "utf-32-be"
			}
		} else if b[1] == 0 {
			if b[2] != 0 || b[3] != 0 {
				enc = "utf-16-le"
			} else {
				enc = "utf-32-le"
			}
		}
	case len(b) == 2:
		if b[0] == 0 {
			enc = "utf-16-be"
		} else if b[1] == 0 {
			enc = "utf-16-le"
		}
	}
	switch enc {
	case "utf-8-sig":
		return decodeUTF8Pass(b[3:])
	case "utf-8":
		return decodeUTF8Pass(b)
	case "utf-16":
		if has(0xFF, 0xFE) {
			return decodeUTF16(b[2:], false)
		}
		return decodeUTF16(b[2:], true)
	case "utf-16-le":
		return decodeUTF16(b, false)
	case "utf-16-be":
		return decodeUTF16(b, true)
	case "utf-32":
		if has(0xFF, 0xFE, 0x00, 0x00) {
			return decodeUTF32(b[4:], false)
		}
		return decodeUTF32(b[4:], true)
	case "utf-32-le":
		return decodeUTF32(b, false)
	default:
		return decodeUTF32(b, true)
	}
}

func decodeUTF8Pass(b []byte) ([]rune, bool) {
	return runesWTF8(string(b))
}

func decodeUTF16(b []byte, be bool) ([]rune, bool) {
	if len(b)%2 != 0 {
		return nil, false
	}
	u := make([]uint16, len(b)/2)
	for i := range u {
		if be {
			u[i] = uint16(b[2*i])<<8 | uint16(b[2*i+1])
		} else {
			u[i] = uint16(b[2*i+1])<<8 | uint16(b[2*i])
		}
	}
	out := make([]rune, 0, len(u))
	for i := 0; i < len(u); i++ {
		c := rune(u[i])
		if c >= 0xD800 && c <= 0xDBFF && i+1 < len(u) && u[i+1] >= 0xDC00 && u[i+1] <= 0xDFFF {
			out = append(out, utf16.DecodeRune(c, rune(u[i+1])))
			i++
			continue
		}
		out = append(out, c) // surrogatepass keeps lone surrogates
	}
	return out, true
}

func decodeUTF32(b []byte, be bool) ([]rune, bool) {
	if len(b)%4 != 0 {
		return nil, false
	}
	out := make([]rune, 0, len(b)/4)
	for i := 0; i < len(b); i += 4 {
		var c uint32
		if be {
			c = uint32(b[i])<<24 | uint32(b[i+1])<<16 | uint32(b[i+2])<<8 | uint32(b[i+3])
		} else {
			c = uint32(b[i+3])<<24 | uint32(b[i+2])<<16 | uint32(b[i+1])<<8 | uint32(b[i])
		}
		if c > 0x10FFFF {
			return nil, false
		}
		out = append(out, rune(c))
	}
	return out, true
}

type jparser struct {
	s     []rune
	i     int
	depth int
}

// LoadsJSON is the strict json.loads of _generation_payload.
func LoadsJSON(body []byte) (any, error) {
	rs, ok := decodeBody(body)
	if !ok {
		return nil, ErrJSON
	}
	p := &jparser{s: rs}
	p.ws()
	v, err := p.value()
	if err != nil {
		return nil, err
	}
	p.ws()
	if p.i != len(p.s) {
		return nil, ErrJSON
	}
	return v, nil
}

func (p *jparser) ws() {
	for p.i < len(p.s) {
		switch p.s[p.i] {
		case ' ', '\t', '\n', '\r':
			p.i++
		default:
			return
		}
	}
}

func (p *jparser) lit(w string) bool {
	r := []rune(w)
	if p.i+len(r) > len(p.s) {
		return false
	}
	for k, c := range r {
		if p.s[p.i+k] != c {
			return false
		}
	}
	p.i += len(r)
	return true
}

func (p *jparser) value() (any, error) {
	if p.i >= len(p.s) {
		return nil, ErrJSON
	}
	switch c := p.s[p.i]; {
	case c == '"':
		p.i++
		return p.str()
	case c == '{':
		return p.object()
	case c == '[':
		return p.array()
	case c == 'n' && p.lit("null"):
		return nil, nil
	case c == 't' && p.lit("true"):
		return true, nil
	case c == 'f' && p.lit("false"):
		return false, nil
	case c == 'N' && p.lit("NaN"), c == 'I' && p.lit("Infinity"), c == '-' && p.lit("-Infinity"):
		return nil, ErrJSON // parse_constant rejects the constant
	case c == '-' || (c >= '0' && c <= '9'):
		return p.number()
	}
	return nil, ErrJSON
}

func isDig(c rune) bool { return c >= '0' && c <= '9' }

func (p *jparser) number() (any, error) {
	start := p.i
	if p.s[p.i] == '-' {
		p.i++
	}
	if p.i >= len(p.s) || !isDig(p.s[p.i]) {
		return nil, ErrJSON
	}
	if p.s[p.i] == '0' {
		p.i++
	} else {
		for p.i < len(p.s) && isDig(p.s[p.i]) {
			p.i++
		}
	}
	isFloat := false
	if p.i+1 < len(p.s) && p.s[p.i] == '.' && isDig(p.s[p.i+1]) {
		isFloat = true
		p.i += 2
		for p.i < len(p.s) && isDig(p.s[p.i]) {
			p.i++
		}
	}
	if p.i < len(p.s) && (p.s[p.i] == 'e' || p.s[p.i] == 'E') {
		j := p.i + 1
		if j < len(p.s) && (p.s[j] == '+' || p.s[j] == '-') {
			j++
		}
		if j < len(p.s) && isDig(p.s[j]) {
			for j < len(p.s) && isDig(p.s[j]) {
				j++
			}
			isFloat = true
			p.i = j
		}
	}
	text := string(p.s[start:p.i])
	if !isFloat {
		digits := strings.TrimPrefix(text, "-")
		if len(digits) > maxIntDigits {
			return nil, ErrJSON
		}
		if strings.Trim(digits, "0") == "" {
			text = "0"
		}
		return Number{Text: text}, nil
	}
	f, err := strconv.ParseFloat(text, 64)
	if err != nil && !errors.Is(err, strconv.ErrRange) {
		return nil, ErrJSON
	}
	return Number{Text: text, Float: true, F: f}, nil
}

func hex4(rs []rune) (rune, bool) {
	if len(rs) < 4 {
		return 0, false
	}
	var v rune
	for _, c := range rs[:4] {
		var d rune
		switch {
		case c >= '0' && c <= '9':
			d = c - '0'
		case c >= 'a' && c <= 'f':
			d = c - 'a' + 10
		case c >= 'A' && c <= 'F':
			d = c - 'A' + 10
		default:
			return 0, false
		}
		v = v<<4 | d
	}
	return v, true
}

func (p *jparser) str() (string, error) {
	var out []byte
	for {
		if p.i >= len(p.s) {
			return "", ErrJSON
		}
		c := p.s[p.i]
		p.i++
		switch {
		case c == '"':
			return string(out), nil
		case c < 0x20:
			return "", ErrJSON
		case c != '\\':
			out = appendWTF8(out, c)
			continue
		}
		if p.i >= len(p.s) {
			return "", ErrJSON
		}
		e := p.s[p.i]
		p.i++
		switch e {
		case '"', '\\', '/':
			out = append(out, byte(e))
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
			v, ok := hex4(p.s[p.i:])
			if !ok {
				return "", ErrJSON
			}
			p.i += 4
			if v >= 0xD800 && v <= 0xDBFF && p.i+1 < len(p.s) && p.s[p.i] == '\\' && p.s[p.i+1] == 'u' {
				// Room for a full escape plus one more character is
				// required by the C scanner before it tries the pair.
				if p.i+6 < len(p.s) {
					v2, ok := hex4(p.s[p.i+2:])
					if !ok {
						return "", ErrJSON
					}
					if v2 >= 0xDC00 && v2 <= 0xDFFF {
						v = utf16.DecodeRune(v, v2)
						p.i += 6
					}
				}
			}
			out = appendWTF8(out, v)
		default:
			return "", ErrJSON
		}
	}
}

func (p *jparser) enter() error {
	p.depth++
	if p.depth > maxJSONDepth {
		return ErrJSON
	}
	return nil
}

func (p *jparser) object() (any, error) {
	if err := p.enter(); err != nil {
		return nil, err
	}
	defer func() { p.depth-- }()
	p.i++
	o := &Object{}
	seen := map[string]bool{}
	p.ws()
	if p.i < len(p.s) && p.s[p.i] == '}' {
		p.i++
		return o, nil
	}
	for {
		if p.i >= len(p.s) || p.s[p.i] != '"' {
			return nil, ErrJSON
		}
		p.i++
		k, err := p.str()
		if err != nil {
			return nil, err
		}
		p.ws()
		if p.i >= len(p.s) || p.s[p.i] != ':' {
			return nil, ErrJSON
		}
		p.i++
		p.ws()
		v, err := p.value()
		if err != nil {
			return nil, err
		}
		if seen[k] {
			return nil, ErrJSON // duplicate JSON key
		}
		seen[k] = true
		o.Keys = append(o.Keys, k)
		o.Vals = append(o.Vals, v)
		p.ws()
		if p.i >= len(p.s) {
			return nil, ErrJSON
		}
		if p.s[p.i] == '}' {
			p.i++
			return o, nil
		}
		if p.s[p.i] != ',' {
			return nil, ErrJSON
		}
		p.i++
		p.ws()
	}
}

func (p *jparser) array() (any, error) {
	if err := p.enter(); err != nil {
		return nil, err
	}
	defer func() { p.depth-- }()
	p.i++
	out := []any{}
	p.ws()
	if p.i < len(p.s) && p.s[p.i] == ']' {
		p.i++
		return out, nil
	}
	for {
		v, err := p.value()
		if err != nil {
			return nil, err
		}
		out = append(out, v)
		p.ws()
		if p.i >= len(p.s) {
			return nil, ErrJSON
		}
		if p.s[p.i] == ']' {
			p.i++
			return out, nil
		}
		if p.s[p.i] != ',' {
			return nil, ErrJSON
		}
		p.i++
		p.ws()
	}
}
