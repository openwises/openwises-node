package upstreamauth

import (
	"math"
	"math/big"
	"strconv"
	"strings"
	"sync/atomic"
	"unicode"
	"unicode/utf8"
)

// Python value model for native JSON documents.
//
// The source keeps native responses as Python objects (json.loads) and then
// applies Python truthiness, str(), slicing and equality to them. These types
// reproduce exactly the object kinds json.loads can produce:
//
//	nil      None
//	bool     bool
//	Int      int (arbitrary precision, canonical decimal)
//	float64  float (NaN/Infinity included)
//	string   str (WTF-8: lone UTF-16 surrogates are kept as their 3-byte
//	         generalized UTF-8 encoding, the way Python keeps them in str)
//	[]any    list
//	*Object  dict with str keys (insertion order, last value wins)
//
// *Dict is the one dict with non-str keys the source builds (flow inputs keyed
// by a native prompt "key" value), with Python hash equality (1 == 1.0 == True).

// Int is a Python int as its canonical decimal text.
type Int struct{ s string }

// IntOf returns the Python int n.
func IntOf(n int) Int { return Int{strconv.Itoa(n)} }

func (i Int) String() string { return i.s }

// Object is a Python dict with str keys, in insertion order.
type Object struct {
	keys []string
	vals map[string]any
}

// NewObject returns an empty object.
func NewObject() *Object { return &Object{vals: map[string]any{}} }

// Obj builds an object from alternating key, value arguments.
func Obj(kv ...any) *Object {
	o := NewObject()
	for i := 0; i+1 < len(kv); i += 2 {
		o.Set(kv[i].(string), kv[i+1])
	}
	return o
}

// Set assigns like dict.__setitem__ (an existing key keeps its position).
func (o *Object) Set(k string, v any) {
	if _, ok := o.vals[k]; !ok {
		o.keys = append(o.keys, k)
	}
	o.vals[k] = v
}

// Get is dict.get(k) (nil when missing).
func (o *Object) Get(k string) any {
	if o == nil {
		return nil
	}
	return o.vals[k]
}

// Lookup is dict.get with presence.
func (o *Object) Lookup(k string) (any, bool) {
	if o == nil {
		return nil, false
	}
	v, ok := o.vals[k]
	return v, ok
}

// Keys returns the keys in insertion order.
func (o *Object) Keys() []string {
	if o == nil {
		return nil
	}
	return append([]string(nil), o.keys...)
}

// Len is len(dict).
func (o *Object) Len() int {
	if o == nil {
		return 0
	}
	return len(o.keys)
}

// Dict is a Python dict whose keys may be any hashable JSON scalar.
type Dict struct {
	keys []any
	vals []any
	idx  map[string]int
}

// NewDict returns an empty dict.
func NewDict() *Dict { return &Dict{idx: map[string]int{}} }

// Set assigns d[k] = v with Python hash equality; unhashable keys are a
// TypeError, exactly as in the source.
func (d *Dict) Set(k, v any) error {
	h, err := hashKey(k)
	if err != nil {
		return err
	}
	if i, ok := d.idx[h]; ok {
		d.vals[i] = v
		return nil
	}
	d.idx[h] = len(d.keys)
	d.keys = append(d.keys, k)
	d.vals = append(d.vals, v)
	return nil
}

// Clear is dict.clear().
func (d *Dict) Clear() { d.keys, d.vals, d.idx = nil, nil, map[string]int{} }

// Len is len(dict).
func (d *Dict) Len() int { return len(d.keys) }

var nanSerial atomic.Int64

func hashKey(k any) (string, error) {
	switch v := k.(type) {
	case nil:
		return "none", nil
	case bool:
		if v {
			return "n:1", nil
		}
		return "n:0", nil
	case Int:
		return "n:" + v.s, nil
	case float64:
		if math.IsNaN(v) {
			// distinct NaN objects never compare equal
			return "nan:" + strconv.FormatInt(nanSerial.Add(1), 10), nil
		}
		if !math.IsInf(v, 0) && v == math.Trunc(v) {
			bf := new(big.Float).SetFloat64(v)
			bi, _ := bf.Int(nil)
			return "n:" + bi.String(), nil
		}
		return "f:" + floatRepr(v), nil
	case string:
		return "s:" + v, nil
	}
	return "", typeError()
}

// truthy is Python bool(v).
func truthy(v any) bool {
	switch x := v.(type) {
	case nil:
		return false
	case bool:
		return x
	case Int:
		return x.s != "0"
	case float64:
		return x != 0
	case string:
		return x != ""
	case []any:
		return len(x) > 0
	case *Object:
		return x.Len() > 0
	case *Dict:
		return x.Len() > 0
	}
	return true
}

// pyEqStr is Python `v == s` for a str literal s.
func pyEqStr(v any, s string) bool {
	x, ok := v.(string)
	return ok && x == s
}

// ---------------------------------------------------------------- code points

// runes decodes WTF-8 (surrogate code points kept) into code points.
func runes(s string) []rune {
	out := make([]rune, 0, len(s))
	for i := 0; i < len(s); {
		if c, n := surrogateAt(s, i); n > 0 {
			out = append(out, c)
			i += n
			continue
		}
		r, n := utf8.DecodeRuneInString(s[i:])
		out = append(out, r)
		i += n
	}
	return out
}

func surrogateAt(s string, i int) (rune, int) {
	if i+2 < len(s) && s[i] == 0xED && s[i+1] >= 0xA0 && s[i+1] <= 0xBF && s[i+2] >= 0x80 && s[i+2] <= 0xBF {
		return rune(0xD000 | rune(s[i+1]&0x3F)<<6 | rune(s[i+2]&0x3F)), 3
	}
	return 0, 0
}

// fromRunes encodes code points as WTF-8.
func fromRunes(rs []rune) string {
	var b strings.Builder
	for _, r := range rs {
		appendRune(&b, r)
	}
	return b.String()
}

func appendRune(b *strings.Builder, r rune) {
	if r >= 0xD800 && r <= 0xDFFF {
		b.WriteByte(0xED)
		b.WriteByte(byte(0x80 | (r>>6)&0x3F))
		b.WriteByte(byte(0x80 | r&0x3F))
		return
	}
	b.WriteRune(r)
}

// runeLen is len(str).
func runeLen(s string) int { return len(runes(s)) }

// head is str[:n].
func head(s string, n int) string {
	rs := runes(s)
	if len(rs) <= n {
		return s
	}
	return fromRunes(rs[:n])
}

// isSpace is Python str.isspace for one code point.
func isSpace(r rune) bool {
	return unicode.IsSpace(r) || r >= 0x1c && r <= 0x1f
}

// pyStrip is str.strip().
func pyStrip(s string) string {
	rs := runes(s)
	i, j := 0, len(rs)
	for i < j && isSpace(rs[i]) {
		i++
	}
	for j > i && isSpace(rs[j-1]) {
		j--
	}
	return fromRunes(rs[i:j])
}

// pyLower is str.lower(): simple lowercase mapping plus the one unconditional
// multi-character special casing (U+0130 -> "i̇").
func pyLower(s string) string {
	var b strings.Builder
	for _, r := range runes(s) {
		if r == 0x130 {
			b.WriteString("i̇")
			continue
		}
		appendRune(&b, unicode.ToLower(r))
	}
	return b.String()
}

// ---------------------------------------------------------------- str/repr

// floatRepr is Python float.__repr__.
func floatRepr(f float64) string {
	switch {
	case math.IsNaN(f):
		return "nan"
	case math.IsInf(f, 1):
		return "inf"
	case math.IsInf(f, -1):
		return "-inf"
	}
	e := strconv.FormatFloat(f, 'e', -1, 64) // [-]d[.ddd]e±XX
	sign := ""
	if e[0] == '-' {
		sign, e = "-", e[1:]
	}
	mant, exps, _ := strings.Cut(e, "e")
	exp, _ := strconv.Atoi(exps)
	digits := strings.Replace(mant, ".", "", 1)
	decpt := exp + 1
	if decpt <= -4 || decpt > 16 {
		out := digits[:1]
		if len(digits) > 1 {
			out += "." + digits[1:]
		}
		x := exp
		es := "+"
		if x < 0 {
			es, x = "-", -x
		}
		xs := strconv.Itoa(x)
		if len(xs) < 2 {
			xs = "0" + xs
		}
		return sign + out + "e" + es + xs
	}
	switch {
	case decpt <= 0:
		return sign + "0." + strings.Repeat("0", -decpt) + digits
	case decpt >= len(digits):
		return sign + digits + strings.Repeat("0", decpt-len(digits)) + ".0"
	default:
		return sign + digits[:decpt] + "." + digits[decpt:]
	}
}

// pyStr is Python str(v).
func pyStr(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return pyRepr(v)
}

// pyRepr is Python repr(v).
func pyRepr(v any) string {
	var b strings.Builder
	writeRepr(&b, v)
	return b.String()
}

func writeRepr(b *strings.Builder, v any) {
	switch x := v.(type) {
	case nil:
		b.WriteString("None")
	case bool:
		if x {
			b.WriteString("True")
		} else {
			b.WriteString("False")
		}
	case Int:
		b.WriteString(x.s)
	case float64:
		b.WriteString(floatRepr(x))
	case string:
		writeStrRepr(b, x)
	case []any:
		b.WriteByte('[')
		for i, e := range x {
			if i > 0 {
				b.WriteString(", ")
			}
			writeRepr(b, e)
		}
		b.WriteByte(']')
	case *Object:
		b.WriteByte('{')
		for i, k := range x.keys {
			if i > 0 {
				b.WriteString(", ")
			}
			writeStrRepr(b, k)
			b.WriteString(": ")
			writeRepr(b, x.vals[k])
		}
		b.WriteByte('}')
	case *Dict:
		b.WriteByte('{')
		for i, k := range x.keys {
			if i > 0 {
				b.WriteString(", ")
			}
			writeRepr(b, k)
			b.WriteString(": ")
			writeRepr(b, x.vals[i])
		}
		b.WriteByte('}')
	default:
		b.WriteString("<?>")
	}
}

const hexdigits = "0123456789abcdef"

func writeStrRepr(b *strings.Builder, s string) {
	quote := '\''
	if strings.ContainsRune(s, '\'') && !strings.ContainsRune(s, '"') {
		quote = '"'
	}
	b.WriteRune(quote)
	for _, r := range runes(s) {
		switch {
		case r == quote || r == '\\':
			b.WriteByte('\\')
			b.WriteRune(r)
		case r == '\t':
			b.WriteString(`\t`)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r < ' ' || r == 0x7f:
			b.WriteString(`\x`)
			b.WriteByte(hexdigits[r>>4])
			b.WriteByte(hexdigits[r&15])
		case r < 0x7f:
			b.WriteRune(r)
		case !(r >= 0xD800 && r <= 0xDFFF) && unicode.IsPrint(r):
			b.WriteRune(r)
		case r <= 0xff:
			b.WriteString(`\x`)
			b.WriteByte(hexdigits[r>>4])
			b.WriteByte(hexdigits[r&15])
		case r <= 0xffff:
			b.WriteString(`\u`)
			writeHex(b, r, 4)
		default:
			b.WriteString(`\U`)
			writeHex(b, r, 8)
		}
	}
	b.WriteRune(quote)
}

func writeHex(b *strings.Builder, r rune, n int) {
	for i := n - 1; i >= 0; i-- {
		b.WriteByte(hexdigits[(r>>(4*i))&15])
	}
}

// ---------------------------------------------------------------- json.dumps

// Dumps is Python json.dumps(v) with default arguments (ensure_ascii,
// separators ", " and ": ", NaN/Infinity allowed, insertion order).
func Dumps(v any) string {
	var b strings.Builder
	writeJSON(&b, v)
	return b.String()
}

func jsonFloat(f float64) string {
	switch {
	case math.IsNaN(f):
		return "NaN"
	case math.IsInf(f, 1):
		return "Infinity"
	case math.IsInf(f, -1):
		return "-Infinity"
	}
	return floatRepr(f)
}

func writeJSON(b *strings.Builder, v any) {
	switch x := v.(type) {
	case nil:
		b.WriteString("null")
	case bool:
		if x {
			b.WriteString("true")
		} else {
			b.WriteString("false")
		}
	case Int:
		b.WriteString(x.s)
	case int:
		b.WriteString(strconv.Itoa(x))
	case float64:
		b.WriteString(jsonFloat(x))
	case string:
		writeJSONStr(b, x)
	case []any:
		b.WriteByte('[')
		for i, e := range x {
			if i > 0 {
				b.WriteString(", ")
			}
			writeJSON(b, e)
		}
		b.WriteByte(']')
	case []*Object:
		b.WriteByte('[')
		for i, e := range x {
			if i > 0 {
				b.WriteString(", ")
			}
			writeJSON(b, e)
		}
		b.WriteByte(']')
	case *Object:
		b.WriteByte('{')
		for i, k := range x.keys {
			if i > 0 {
				b.WriteString(", ")
			}
			writeJSONStr(b, k)
			b.WriteString(": ")
			writeJSON(b, x.vals[k])
		}
		b.WriteByte('}')
	case *Dict:
		b.WriteByte('{')
		for i, k := range x.keys {
			if i > 0 {
				b.WriteString(", ")
			}
			switch kk := k.(type) {
			case string:
				writeJSONStr(b, kk)
			case bool:
				if kk {
					b.WriteString(`"true"`)
				} else {
					b.WriteString(`"false"`)
				}
			case nil:
				b.WriteString(`"null"`)
			case Int:
				b.WriteString(`"` + kk.s + `"`)
			case float64:
				b.WriteString(`"` + jsonFloat(kk) + `"`)
			}
			b.WriteString(": ")
			writeJSON(b, x.vals[i])
		}
		b.WriteByte('}')
	default:
		b.WriteString("null")
	}
}

func writeJSONStr(b *strings.Builder, s string) {
	b.WriteByte('"')
	for _, r := range runes(s) {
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
			case r >= ' ' && r <= '~':
				b.WriteRune(r)
			case r > 0xffff:
				r -= 0x10000
				b.WriteString(`\u`)
				writeHex(b, 0xD800|(r>>10), 4)
				b.WriteString(`\u`)
				writeHex(b, 0xDC00|(r&0x3FF), 4)
			default:
				b.WriteString(`\u`)
				writeHex(b, r, 4)
			}
		}
	}
	b.WriteByte('"')
}
