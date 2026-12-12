package ideextensions

// A small Python-exact JSON layer: json.loads (strict scanner, ordered dicts
// with last-value-wins duplicates at the first key position, int/float
// distinction, NaN/Infinity constants, lone surrogates) and json.dumps with
// its defaults (ensure_ascii, ", " / ": " separators, allow_nan). The seed
// transform must re-serialise existing user values byte-for-byte as the
// Python source does.

import (
	"bytes"
	"errors"
	"math"
	"math/big"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

var errJSON = errors.New("invalid JSON value")

type pyKind int

const (
	pyNull pyKind = iota
	pyBool
	pyInt
	pyFloat
	pyStr
	pyList
	pyDict
)

type pyPair struct {
	key []rune
	val *pyValue
}

type pyValue struct {
	kind  pyKind
	b     bool
	i     *big.Int
	f     float64
	s     []rune
	list  []*pyValue
	pairs []pyPair
}

func bigInt(n int64) *big.Int { return big.NewInt(n) }

func pyString(s string) *pyValue { return &pyValue{kind: pyStr, s: []rune(s)} }

func runesEqual(a []rune, b string) bool {
	br := []rune(b)
	if len(a) != len(br) {
		return false
	}
	for i := range a {
		if a[i] != br[i] {
			return false
		}
	}
	return true
}

// get mirrors dict.get(key) for a str key.
func (v *pyValue) get(key string) (*pyValue, bool) {
	for _, p := range v.pairs {
		if runesEqual(p.key, key) {
			return p.val, true
		}
	}
	return nil, false
}

// set mirrors dict[key] = val (existing position kept, else appended).
func (v *pyValue) set(key string, val *pyValue) { v.setRunes([]rune(key), val) }

func (v *pyValue) setRunes(key []rune, val *pyValue) {
	for i, p := range v.pairs {
		if len(p.key) == len(key) {
			same := true
			for j := range key {
				if p.key[j] != key[j] {
					same = false
					break
				}
			}
			if same {
				v.pairs[i].val = val
				return
			}
		}
	}
	v.pairs = append(v.pairs, pyPair{key: key, val: val})
}

// ---- decoding ----

// pyLoadsText mirrors json.loads(str): a leading U+FEFF is an error.
func pyLoadsText(s string) (*pyValue, error) {
	if !utf8.ValidString(s) {
		return nil, errJSON // sqlite3 TEXT decoding would already fail
	}
	r := []rune(s)
	if len(r) > 0 && r[0] == 0xFEFF {
		return nil, errJSON
	}
	return pyLoadsRunes(r)
}

// pyLoadsBytes mirrors json.loads(bytes): json.detect_encoding (UTF-8 with
// optional BOM, UTF-16/32 with or without BOM) and decoding with
// 'surrogatepass'.
func pyLoadsBytes(b []byte) (*pyValue, error) {
	var r []rune
	var ok bool
	switch enc := detectEncoding(b); enc {
	case "utf-32":
		if b[0] == 0xFF {
			r, ok = decodeUTF32(b[4:], false)
		} else {
			r, ok = decodeUTF32(b[4:], true)
		}
	case "utf-16":
		r, ok = decodeUTF16(b[2:], b[0] == 0xFE)
	case "utf-8-sig":
		r, ok = decodeUTF8SurrogatePass(b[3:])
	case "utf-16-be":
		r, ok = decodeUTF16(b, true)
	case "utf-16-le":
		r, ok = decodeUTF16(b, false)
	case "utf-32-be":
		r, ok = decodeUTF32(b, true)
	case "utf-32-le":
		r, ok = decodeUTF32(b, false)
	default:
		r, ok = decodeUTF8SurrogatePass(b)
	}
	if !ok {
		return nil, errJSON
	}
	return pyLoadsRunes(r)
}

func detectEncoding(b []byte) string {
	has := func(p ...byte) bool { return bytes.HasPrefix(b, p) }
	switch {
	case has(0x00, 0x00, 0xFE, 0xFF), has(0xFF, 0xFE, 0x00, 0x00):
		return "utf-32"
	case has(0xFE, 0xFF), has(0xFF, 0xFE):
		return "utf-16"
	case has(0xEF, 0xBB, 0xBF):
		return "utf-8-sig"
	}
	if len(b) >= 4 {
		if b[0] == 0 {
			if b[1] != 0 {
				return "utf-16-be"
			}
			return "utf-32-be"
		}
		if b[1] == 0 {
			if b[2] != 0 || b[3] != 0 {
				return "utf-16-le"
			}
			return "utf-32-le"
		}
	} else if len(b) == 2 {
		if b[0] == 0 {
			return "utf-16-be"
		}
		if b[1] == 0 {
			return "utf-16-le"
		}
	}
	return "utf-8"
}

func decodeUTF16(b []byte, be bool) ([]rune, bool) {
	if len(b)%2 != 0 {
		return nil, false
	}
	units := make([]uint16, len(b)/2)
	for i := range units {
		if be {
			units[i] = uint16(b[2*i])<<8 | uint16(b[2*i+1])
		} else {
			units[i] = uint16(b[2*i+1])<<8 | uint16(b[2*i])
		}
	}
	out := make([]rune, 0, len(units))
	for i := 0; i < len(units); i++ {
		u := rune(units[i])
		if u >= 0xD800 && u <= 0xDBFF && i+1 < len(units) && units[i+1] >= 0xDC00 && units[i+1] <= 0xDFFF {
			out = append(out, 0x10000+(u-0xD800)<<10+(rune(units[i+1])-0xDC00))
			i++
			continue
		}
		out = append(out, u) // surrogatepass keeps lone surrogates
	}
	return out, true
}

func decodeUTF32(b []byte, be bool) ([]rune, bool) {
	if len(b)%4 != 0 {
		return nil, false
	}
	out := make([]rune, 0, len(b)/4)
	for i := 0; i < len(b); i += 4 {
		var v uint32
		if be {
			v = uint32(b[i])<<24 | uint32(b[i+1])<<16 | uint32(b[i+2])<<8 | uint32(b[i+3])
		} else {
			v = uint32(b[i+3])<<24 | uint32(b[i+2])<<16 | uint32(b[i+1])<<8 | uint32(b[i])
		}
		if v > 0x10FFFF {
			return nil, false
		}
		out = append(out, rune(v))
	}
	return out, true
}

func decodeUTF8SurrogatePass(b []byte) ([]rune, bool) {
	out := make([]rune, 0, len(b))
	for i := 0; i < len(b); {
		c := b[i]
		if c == 0xED && i+2 < len(b) && b[i+1] >= 0xA0 && b[i+1] <= 0xBF && b[i+2]&0xC0 == 0x80 {
			out = append(out, rune(c&0x0F)<<12|rune(b[i+1]&0x3F)<<6|rune(b[i+2]&0x3F))
			i += 3
			continue
		}
		r, n := utf8.DecodeRune(b[i:])
		if r == utf8.RuneError && n <= 1 {
			return nil, false
		}
		out = append(out, r)
		i += n
	}
	return out, true
}

type pyScanner struct {
	s   []rune
	pos int
}

func isWS(r rune) bool { return r == ' ' || r == '\t' || r == '\n' || r == '\r' }

func (p *pyScanner) ws() {
	for p.pos < len(p.s) && isWS(p.s[p.pos]) {
		p.pos++
	}
}

func pyLoadsRunes(r []rune) (*pyValue, error) {
	p := &pyScanner{s: r}
	p.ws()
	v, err := p.value()
	if err != nil {
		return nil, err
	}
	p.ws()
	if p.pos != len(p.s) {
		return nil, errJSON
	}
	return v, nil
}

func (p *pyScanner) has(lit string) bool {
	l := []rune(lit)
	if p.pos+len(l) > len(p.s) {
		return false
	}
	for i := range l {
		if p.s[p.pos+i] != l[i] {
			return false
		}
	}
	return true
}

func isDigit(r rune) bool { return r >= '0' && r <= '9' }

func (p *pyScanner) value() (*pyValue, error) {
	if p.pos >= len(p.s) {
		return nil, errJSON
	}
	switch c := p.s[p.pos]; {
	case c == '"':
		p.pos++
		s, err := p.str()
		if err != nil {
			return nil, err
		}
		return &pyValue{kind: pyStr, s: s}, nil
	case c == '{':
		return p.object()
	case c == '[':
		return p.array()
	case p.has("null"):
		p.pos += 4
		return &pyValue{kind: pyNull}, nil
	case p.has("true"):
		p.pos += 4
		return &pyValue{kind: pyBool, b: true}, nil
	case p.has("false"):
		p.pos += 5
		return &pyValue{kind: pyBool}, nil
	}
	if v, ok := p.number(); ok {
		return v, nil
	}
	switch {
	case p.has("NaN"):
		p.pos += 3
		return &pyValue{kind: pyFloat, f: math.NaN()}, nil
	case p.has("Infinity"):
		p.pos += 8
		return &pyValue{kind: pyFloat, f: math.Inf(1)}, nil
	case p.has("-Infinity"):
		p.pos += 9
		return &pyValue{kind: pyFloat, f: math.Inf(-1)}, nil
	}
	return nil, errJSON
}

// number mirrors NUMBER_RE = (-?(?:0|[1-9][0-9]*))(\.[0-9]+)?([eE][-+]?[0-9]+)?
func (p *pyScanner) number() (*pyValue, bool) {
	i := p.pos
	s := p.s
	if i < len(s) && s[i] == '-' {
		i++
	}
	if i >= len(s) || !isDigit(s[i]) {
		return nil, false
	}
	if s[i] == '0' {
		i++
	} else {
		for i < len(s) && isDigit(s[i]) {
			i++
		}
	}
	intEnd := i
	isFloat := false
	if i+1 < len(s) && s[i] == '.' && isDigit(s[i+1]) {
		i += 2
		for i < len(s) && isDigit(s[i]) {
			i++
		}
		isFloat = true
	}
	if i < len(s) && (s[i] == 'e' || s[i] == 'E') {
		j := i + 1
		if j < len(s) && (s[j] == '+' || s[j] == '-') {
			j++
		}
		if j < len(s) && isDigit(s[j]) {
			for j < len(s) && isDigit(s[j]) {
				j++
			}
			i = j
			isFloat = true
		}
	}
	text := string(s[p.pos:i])
	if !isFloat {
		n, ok := new(big.Int).SetString(string(s[p.pos:intEnd]), 10)
		if !ok {
			return nil, false
		}
		p.pos = i
		return &pyValue{kind: pyInt, i: n}, true
	}
	f, err := strconv.ParseFloat(text, 64)
	if err != nil && !errors.Is(err, strconv.ErrRange) {
		return nil, false
	}
	p.pos = i
	return &pyValue{kind: pyFloat, f: f}, true
}

func hexVal(rs []rune) (rune, bool) {
	if len(rs) != 4 {
		return 0, false
	}
	var v rune
	for _, c := range rs {
		v <<= 4
		switch {
		case c >= '0' && c <= '9':
			v |= c - '0'
		case c >= 'a' && c <= 'f':
			v |= c - 'a' + 10
		case c >= 'A' && c <= 'F':
			v |= c - 'A' + 10
		default:
			return 0, false
		}
	}
	return v, true
}

func (p *pyScanner) str() ([]rune, error) {
	out := []rune{}
	for {
		if p.pos >= len(p.s) {
			return nil, errJSON
		}
		c := p.s[p.pos]
		p.pos++
		switch {
		case c == '"':
			return out, nil
		case c < 0x20:
			return nil, errJSON // strict: control characters not allowed
		case c != '\\':
			out = append(out, c)
			continue
		}
		if p.pos >= len(p.s) {
			return nil, errJSON
		}
		e := p.s[p.pos]
		p.pos++
		switch e {
		case '"', '\\', '/':
			out = append(out, e)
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
			if p.pos+4 > len(p.s) {
				return nil, errJSON
			}
			u, ok := hexVal(p.s[p.pos : p.pos+4])
			if !ok {
				return nil, errJSON
			}
			p.pos += 4
			if u >= 0xD800 && u <= 0xDBFF && p.pos+6 <= len(p.s) && p.s[p.pos] == '\\' && p.s[p.pos+1] == 'u' {
				if u2, ok := hexVal(p.s[p.pos+2 : p.pos+6]); ok && u2 >= 0xDC00 && u2 <= 0xDFFF {
					u = 0x10000 + (u-0xD800)<<10 + (u2 - 0xDC00)
					p.pos += 6
				}
			}
			out = append(out, u)
		default:
			return nil, errJSON
		}
	}
}

func (p *pyScanner) object() (*pyValue, error) {
	p.pos++ // {
	v := &pyValue{kind: pyDict}
	p.ws()
	if p.pos < len(p.s) && p.s[p.pos] == '}' {
		p.pos++
		return v, nil
	}
	for {
		if p.pos >= len(p.s) || p.s[p.pos] != '"' {
			return nil, errJSON
		}
		p.pos++
		key, err := p.str()
		if err != nil {
			return nil, err
		}
		p.ws()
		if p.pos >= len(p.s) || p.s[p.pos] != ':' {
			return nil, errJSON
		}
		p.pos++
		p.ws()
		val, err := p.value()
		if err != nil {
			return nil, err
		}
		v.setRunes(key, val)
		p.ws()
		if p.pos >= len(p.s) {
			return nil, errJSON
		}
		switch p.s[p.pos] {
		case '}':
			p.pos++
			return v, nil
		case ',':
			p.pos++
			p.ws()
		default:
			return nil, errJSON
		}
	}
}

func (p *pyScanner) array() (*pyValue, error) {
	p.pos++ // [
	v := &pyValue{kind: pyList}
	p.ws()
	if p.pos < len(p.s) && p.s[p.pos] == ']' {
		p.pos++
		return v, nil
	}
	for {
		val, err := p.value()
		if err != nil {
			return nil, err
		}
		v.list = append(v.list, val)
		p.ws()
		if p.pos >= len(p.s) {
			return nil, errJSON
		}
		switch p.s[p.pos] {
		case ']':
			p.pos++
			return v, nil
		case ',':
			p.pos++
			p.ws()
		default:
			return nil, errJSON
		}
	}
}

// ---- encoding (json.dumps defaults) ----

func pyDumps(v *pyValue) string {
	var b strings.Builder
	dumpTo(&b, v)
	return b.String()
}

func dumpTo(b *strings.Builder, v *pyValue) {
	switch v.kind {
	case pyNull:
		b.WriteString("null")
	case pyBool:
		if v.b {
			b.WriteString("true")
		} else {
			b.WriteString("false")
		}
	case pyInt:
		b.WriteString(v.i.String())
	case pyFloat:
		switch {
		case math.IsNaN(v.f):
			b.WriteString("NaN")
		case math.IsInf(v.f, 1):
			b.WriteString("Infinity")
		case math.IsInf(v.f, -1):
			b.WriteString("-Infinity")
		default:
			b.WriteString(pyFloatRepr(v.f))
		}
	case pyStr:
		writeASCIIString(b, v.s)
	case pyList:
		b.WriteByte('[')
		for i, x := range v.list {
			if i > 0 {
				b.WriteString(", ")
			}
			dumpTo(b, x)
		}
		b.WriteByte(']')
	case pyDict:
		b.WriteByte('{')
		for i, p := range v.pairs {
			if i > 0 {
				b.WriteString(", ")
			}
			writeASCIIString(b, p.key)
			b.WriteString(": ")
			dumpTo(b, p.val)
		}
		b.WriteByte('}')
	}
}

func hex4(r rune) string {
	s := strconv.FormatInt(int64(r), 16)
	return strings.Repeat("0", 4-len(s)) + s
}

// writeASCIIString is py_encode_basestring_ascii (ESCAPE_ASCII [\\"]|[^ -~]).
func writeASCIIString(b *strings.Builder, s []rune) {
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '\\':
			b.WriteString(`\\`)
		case '"':
			b.WriteString(`\"`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			switch {
			case r >= ' ' && r <= '~':
				b.WriteRune(r)
			case r >= 0x10000:
				n := r - 0x10000
				b.WriteString(`\u` + hex4(0xD800|(n>>10)&0x3FF) + `\u` + hex4(0xDC00|n&0x3FF))
			default:
				b.WriteString(`\u` + hex4(r))
			}
		}
	}
	b.WriteByte('"')
}

// pyFloatRepr is Python float.__repr__ for finite values.
func pyFloatRepr(f float64) string {
	sci := strconv.FormatFloat(f, 'e', -1, 64)
	i := strings.IndexByte(sci, 'e')
	exp, _ := strconv.Atoi(sci[i+1:])
	if exp >= -4 && exp < 16 {
		s := strconv.FormatFloat(f, 'f', -1, 64)
		if !strings.Contains(s, ".") {
			s += ".0"
		}
		return s
	}
	return sci
}

// pyStrFloat is Python str(float), including inf/nan spellings.
func pyStrFloat(f float64) string {
	switch {
	case math.IsNaN(f):
		return "nan"
	case math.IsInf(f, 1):
		return "inf"
	case math.IsInf(f, -1):
		return "-inf"
	}
	return pyFloatRepr(f)
}

// pyLower is Python str.lower for comparison purposes: Go simple lowercase
// plus the one unconditional SpecialCasing expansion (U+0130 -> "i̇").
func pyLower(s []rune) []rune {
	out := make([]rune, 0, len(s))
	for _, r := range s {
		if r == 0x130 {
			out = append(out, 'i', 0x307)
			continue
		}
		if r >= 0xD800 && r <= 0xDFFF {
			out = append(out, r)
			continue
		}
		out = append(out, unicode.ToLower(r))
	}
	return out
}
