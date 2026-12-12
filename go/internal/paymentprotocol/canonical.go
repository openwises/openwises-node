package paymentprotocol

import (
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

// decodeJSON preserves exact integer lexemes and Python Unicode codepoints.
// A lone surrogate is internally represented as its three WTF-8 bytes,
// not as a valid wire UTF-8 string. Signature encoding rejects it.
func decodeJSON(raw []byte, strict bool) (any, error) {
	d := jsonReader{raw: raw, strict: strict}
	v, e := d.value()
	d.ws()
	if e != nil || d.i != len(raw) {
		return nil, paymentError("Invalid callback JSON")
	}
	return v, nil
}

type jsonReader struct {
	raw    []byte
	i      int
	strict bool
}

func (d *jsonReader) ws() {
	for d.i < len(d.raw) && strings.ContainsRune(" \t\r\n", rune(d.raw[d.i])) {
		d.i++
	}
}
func (d *jsonReader) value() (any, error) {
	d.ws()
	if d.i >= len(d.raw) {
		return nil, fmt.Errorf("eof")
	}
	switch d.raw[d.i] {
	case '"':
		return d.text()
	case '{':
		d.i++
		m := Object{}
		d.ws()
		if d.i < len(d.raw) && d.raw[d.i] == '}' {
			d.i++
			return m, nil
		}
		for {
			d.ws()
			if d.i >= len(d.raw) || d.raw[d.i] != '"' {
				return nil, fmt.Errorf("key")
			}
			k, e := d.text()
			if e != nil {
				return nil, e
			}
			d.ws()
			if d.i >= len(d.raw) || d.raw[d.i] != ':' {
				return nil, fmt.Errorf("colon")
			}
			d.i++
			v, e := d.value()
			if e != nil {
				return nil, e
			}
			if _, exists := m[k]; exists && d.strict {
				return nil, fmt.Errorf("duplicate")
			}
			m[k] = v
			d.ws()
			if d.i >= len(d.raw) {
				return nil, fmt.Errorf("object")
			}
			ch := d.raw[d.i]
			d.i++
			if ch == '}' {
				return m, nil
			}
			if ch != ',' {
				return nil, fmt.Errorf("comma")
			}
		}
	case '[':
		d.i++
		a := []any{}
		d.ws()
		if d.i < len(d.raw) && d.raw[d.i] == ']' {
			d.i++
			return a, nil
		}
		for {
			v, e := d.value()
			if e != nil {
				return nil, e
			}
			a = append(a, v)
			d.ws()
			if d.i >= len(d.raw) {
				return nil, fmt.Errorf("array")
			}
			ch := d.raw[d.i]
			d.i++
			if ch == ']' {
				return a, nil
			}
			if ch != ',' {
				return nil, fmt.Errorf("comma")
			}
		}
	}
	start := d.i
	for d.i < len(d.raw) && !strings.ContainsRune(" \t\r\n,]}", rune(d.raw[d.i])) {
		d.i++
	}
	s := string(d.raw[start:d.i])
	switch s {
	case "null":
		return nil, nil
	case "true":
		return true, nil
	case "false":
		return false, nil
	case "NaN":
		if !d.strict {
			return math.NaN(), nil
		}
	case "Infinity":
		if !d.strict {
			return math.Inf(1), nil
		}
	case "-Infinity":
		if !d.strict {
			return math.Inf(-1), nil
		}
	}
	if !json.Valid([]byte(s)) {
		return nil, fmt.Errorf("number")
	}
	if s == "" || !(s[0] == '-' || s[0] >= '0' && s[0] <= '9') {
		return nil, fmt.Errorf("value")
	}
	return json.Number(s), nil
}
func appendCodepoint(b []byte, r rune) []byte {
	if r >= 0xd800 && r <= 0xdfff {
		return append(b, byte(0xe0|(r>>12)), byte(0x80|((r>>6)&63)), byte(0x80|(r&63)))
	}
	return utf8.AppendRune(b, r)
}
func (d *jsonReader) hex4() (rune, error) {
	if d.i+4 > len(d.raw) {
		return 0, fmt.Errorf("unicode")
	}
	v, e := strconv.ParseUint(string(d.raw[d.i:d.i+4]), 16, 16)
	d.i += 4
	return rune(v), e
}
func (d *jsonReader) text() (string, error) {
	d.i++
	b := []byte{}
	for d.i < len(d.raw) {
		c := d.raw[d.i]
		d.i++
		if c == '"' {
			return string(b), nil
		}
		if c < 32 {
			return "", fmt.Errorf("control")
		}
		if c != '\\' {
			if c < 128 {
				b = append(b, c)
				continue
			}
			d.i--
			r, n := utf8.DecodeRune(d.raw[d.i:])
			if r == utf8.RuneError && n == 1 {
				return "", fmt.Errorf("utf8")
			}
			b = append(b, d.raw[d.i:d.i+n]...)
			d.i += n
			continue
		}
		if d.i >= len(d.raw) {
			return "", fmt.Errorf("escape")
		}
		e := d.raw[d.i]
		d.i++
		switch e {
		case '"', '\\', '/':
			b = append(b, e)
		case 'b':
			b = append(b, '\b')
		case 'f':
			b = append(b, '\f')
		case 'n':
			b = append(b, '\n')
		case 'r':
			b = append(b, '\r')
		case 't':
			b = append(b, '\t')
		case 'u':
			r, err := d.hex4()
			if err != nil {
				return "", err
			}
			if r >= 0xd800 && r <= 0xdbff && d.i+6 <= len(d.raw) && string(d.raw[d.i:d.i+2]) == `\u` {
				save := d.i
				d.i += 2
				low, err := d.hex4()
				if err == nil && low >= 0xdc00 && low <= 0xdfff {
					r = 0x10000 + (r-0xd800)*1024 + (low - 0xdc00)
				} else {
					d.i = save
				}
			}
			b = appendCodepoint(b, r)
		default:
			return "", fmt.Errorf("escape")
		}
	}
	return "", fmt.Errorf("unterminated")
}
func canonicalText(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '"', '\\':
			b.WriteByte('\\')
			b.WriteByte(c)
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
			if c < 32 {
				fmt.Fprintf(&b, `\u%04x`, c)
			} else {
				b.WriteByte(c)
			}
		}
	}
	b.WriteByte('"')
	return b.String()
}
func CanonicalRaw(raw []byte) (string, error) {
	v, e := decodeJSON(raw, false)
	if e != nil {
		return "", e
	}
	return CanonicalNOW(v)
}
func CanonicalNOW(v any) (string, error) {
	switch x := v.(type) {
	case nil:
		return "null", nil
	case bool:
		if x {
			return "true", nil
		}
		return "false", nil
	case string:
		return canonicalText(x), nil
	case json.Number:
		if !strings.ContainsAny(string(x), ".eE") {
			n, ok := integer(x)
			if !ok {
				return "", paymentError("Invalid numeric payload")
			}
			return n.String(), nil
		}
		f, _ := strconv.ParseFloat(string(x), 64)
		return canonicalFloat(f)
	case float64:
		return canonicalFloat(x)
	case int, int64:
		return pyString(x), nil
	case []any:
		a := make([]string, len(x))
		for i, v := range x {
			s, e := CanonicalNOW(v)
			if e != nil {
				return "", e
			}
			a[i] = s
		}
		return "[" + strings.Join(a, ",") + "]", nil
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		a := []string{}
		for _, k := range keys {
			s, e := CanonicalNOW(x[k])
			if e != nil {
				return "", e
			}
			a = append(a, canonicalText(k)+":"+s)
		}
		return "{" + strings.Join(a, ",") + "}", nil
	}
	return "", paymentError("Invalid callback payload")
}
func canonicalFloat(f float64) (string, error) {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return "", paymentError("Invalid numeric payload")
	}
	if f == 0 {
		return "0", nil
	}
	a := math.Abs(f)
	if a >= 1e-6 && a < 1e21 {
		return strconv.FormatFloat(f, 'f', -1, 64), nil
	}
	s := strconv.FormatFloat(f, 'e', -1, 64)
	parts := strings.Split(s, "e")
	e, _ := strconv.Atoi(parts[1])
	sign := "+"
	if e < 0 {
		sign = "-"
		e = -e
	}
	return strings.TrimSuffix(parts[0], ".0") + "e" + sign + strconv.Itoa(e), nil
}
