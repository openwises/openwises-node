// record.go: insertion-ordered JSON records.
//
// Python dicts preserve insertion order, and agent_credentials.write()
// emits json.dumps(record, separators=(",", ":")) in that order. The Go
// port keeps the same order so a credential file written by Go is
// byte-identical to one written by Python for the same inputs (pinned by
// the credentials golden fixture), and so a file written by Python reads
// back with identical field order. Numbers keep their literal form
// (JSONNumber) so integer-type checks match Python's json module, where
// "1.0" is a float and never an int.
package connectivity

import (
	"fmt"
	"strconv"
	"strings"
)

// JSONNumber is a JSON number literal, kept verbatim.
type JSONNumber string

// Record is an insertion-ordered JSON object, the Go analog of the Python
// credential record dict.
type Record struct {
	keys []string
	vals map[string]any
}

// NewRecord returns an empty record.
func NewRecord() *Record { return &Record{vals: map[string]any{}} }

// Get returns the value for key, reporting presence.
func (r *Record) Get(key string) (any, bool) {
	v, ok := r.vals[key]
	return v, ok
}

// Set stores value under key, appending the key on first use.
func (r *Record) Set(key string, value any) {
	if _, ok := r.vals[key]; !ok {
		r.keys = append(r.keys, key)
	}
	r.vals[key] = value
}

// Pop removes key if present.
func (r *Record) Pop(key string) {
	if _, ok := r.vals[key]; !ok {
		return
	}
	delete(r.vals, key)
	for i, k := range r.keys {
		if k == key {
			r.keys = append(r.keys[:i], r.keys[i+1:]...)
			return
		}
	}
}

// Has reports whether key is present (even with a nil value).
func (r *Record) Has(key string) bool { _, ok := r.vals[key]; return ok }

// Keys returns the insertion-ordered keys.
func (r *Record) Keys() []string { return append([]string(nil), r.keys...) }

// Str returns the string value for key, or ("", false).
func (r *Record) Str(key string) (string, bool) {
	v, ok := r.vals[key]
	if !ok {
		return "", false
	}
	s, ok := v.(string)
	return s, ok
}

// Int returns the strict-integer value for key (see StrictInt).
func (r *Record) Int(key string) (int64, bool) {
	v, ok := r.vals[key]
	if !ok {
		return 0, false
	}
	return StrictInt(v)
}

// Bool returns the bool value for key, or (false, false).
func (r *Record) Bool(key string) (bool, bool) {
	v, ok := r.vals[key]
	if !ok {
		return false, false
	}
	b, ok := v.(bool)
	return b, ok
}

// MarshalJSON renders the record compactly, in insertion order, with
// Python json.dumps(ensure_ascii=True) string escaping.
func (r *Record) MarshalJSON() ([]byte, error) {
	var b strings.Builder
	b.WriteByte('{')
	for i, k := range r.keys {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(pyJSONString(k))
		b.WriteByte(':')
		s, err := marshalOrderedValue(r.vals[k])
		if err != nil {
			return nil, err
		}
		b.WriteString(s)
	}
	b.WriteByte('}')
	return []byte(b.String()), nil
}

func marshalOrderedValue(v any) (string, error) {
	switch t := v.(type) {
	case nil:
		return "null", nil
	case string:
		return pyJSONString(t), nil
	case bool:
		if t {
			return "true", nil
		}
		return "false", nil
	case int64:
		return strconv.FormatInt(t, 10), nil
	case int:
		return strconv.Itoa(t), nil
	case JSONNumber:
		return string(t), nil
	case *Record:
		raw, err := t.MarshalJSON()
		return string(raw), err
	case []any:
		parts := make([]string, len(t))
		for i, item := range t {
			s, err := marshalOrderedValue(item)
			if err != nil {
				return "", err
			}
			parts[i] = s
		}
		return "[" + strings.Join(parts, ",") + "]", nil
	default:
		return "", fmt.Errorf("unsupported record value type %T", v)
	}
}

// pyJSONString renders a string exactly like Python's
// json.dumps(s, ensure_ascii=True): the characters ", \, the short
// escapes, other control characters as \u00xx, and every non-ASCII code
// point as \uXXXX (with surrogate pairs above U+FFFF).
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

// ParseOrderedJSON parses JSON the way Python's json.loads with a
// duplicate-rejecting object hook does, preserving object key order.
// Constants (NaN, Infinity) are rejected: Python's default parser accepts
// them, but every downstream check in this package rejects non-integer /
// non-string values, so both sides fail with the same credential error.
func ParseOrderedJSON(data []byte) (any, error) {
	p := &jsonParser{data: data}
	v, err := p.value()
	if err != nil {
		return nil, err
	}
	p.ws()
	if p.pos != len(p.data) {
		return nil, fmt.Errorf("trailing data after JSON value")
	}
	return v, nil
}

type jsonParser struct {
	data []byte
	pos  int
}

func (p *jsonParser) ws() {
	for p.pos < len(p.data) {
		switch p.data[p.pos] {
		case ' ', '\t', '\n', '\r':
			p.pos++
		default:
			return
		}
	}
}

func (p *jsonParser) value() (any, error) {
	p.ws()
	if p.pos >= len(p.data) {
		return nil, fmt.Errorf("unexpected end of JSON input")
	}
	switch c := p.data[p.pos]; {
	case c == '{':
		return p.object()
	case c == '[':
		return p.array()
	case c == '"':
		return p.str()
	case c == 't':
		return p.literal("true", true)
	case c == 'f':
		return p.literal("false", false)
	case c == 'n':
		return p.literal("null", nil)
	case c == '-' || (c >= '0' && c <= '9'):
		return p.number()
	default:
		return nil, fmt.Errorf("unexpected character %q in JSON input", c)
	}
}

func (p *jsonParser) literal(word string, v any) (any, error) {
	if p.pos+len(word) > len(p.data) || string(p.data[p.pos:p.pos+len(word)]) != word {
		return nil, fmt.Errorf("invalid JSON literal")
	}
	p.pos += len(word)
	return v, nil
}

func (p *jsonParser) object() (any, error) {
	rec := NewRecord()
	p.pos++ // consume '{'
	p.ws()
	if p.pos < len(p.data) && p.data[p.pos] == '}' {
		p.pos++
		return rec, nil
	}
	for {
		p.ws()
		if p.pos >= len(p.data) || p.data[p.pos] != '"' {
			return nil, fmt.Errorf("expected object key string")
		}
		key, err := p.str()
		if err != nil {
			return nil, err
		}
		if rec.Has(key) {
			return nil, fmt.Errorf("duplicate object key %q", key)
		}
		p.ws()
		if p.pos >= len(p.data) || p.data[p.pos] != ':' {
			return nil, fmt.Errorf("expected ':' in object")
		}
		p.pos++
		val, err := p.value()
		if err != nil {
			return nil, err
		}
		rec.Set(key, val)
		p.ws()
		if p.pos >= len(p.data) {
			return nil, fmt.Errorf("unterminated object")
		}
		switch p.data[p.pos] {
		case ',':
			p.pos++
		case '}':
			p.pos++
			return rec, nil
		default:
			return nil, fmt.Errorf("expected ',' or '}' in object")
		}
	}
}

func (p *jsonParser) array() (any, error) {
	out := []any{}
	p.pos++ // consume '['
	p.ws()
	if p.pos < len(p.data) && p.data[p.pos] == ']' {
		p.pos++
		return out, nil
	}
	for {
		val, err := p.value()
		if err != nil {
			return nil, err
		}
		out = append(out, val)
		p.ws()
		if p.pos >= len(p.data) {
			return nil, fmt.Errorf("unterminated array")
		}
		switch p.data[p.pos] {
		case ',':
			p.pos++
		case ']':
			p.pos++
			return out, nil
		default:
			return nil, fmt.Errorf("expected ',' or ']' in array")
		}
	}
}

func (p *jsonParser) str() (string, error) {
	p.pos++ // consume opening quote
	var b strings.Builder
	for p.pos < len(p.data) {
		c := p.data[p.pos]
		p.pos++
		switch c {
		case '"':
			return b.String(), nil
		case '\\':
			if p.pos >= len(p.data) {
				return "", fmt.Errorf("unterminated escape")
			}
			esc := p.data[p.pos]
			p.pos++
			switch esc {
			case '"':
				b.WriteByte('"')
			case '\\':
				b.WriteByte('\\')
			case '/':
				b.WriteByte('/')
			case 'b':
				b.WriteByte('\b')
			case 'f':
				b.WriteByte('\f')
			case 'n':
				b.WriteByte('\n')
			case 'r':
				b.WriteByte('\r')
			case 't':
				b.WriteByte('\t')
			case 'u':
				r, err := p.unicodeEscape()
				if err != nil {
					return "", err
				}
				b.WriteRune(r)
			default:
				return "", fmt.Errorf("invalid escape \\%c", esc)
			}
		default:
			if c < 0x20 {
				return "", fmt.Errorf("unescaped control character in string")
			}
			b.WriteByte(c)
		}
	}
	return "", fmt.Errorf("unterminated string")
}

func (p *jsonParser) unicodeEscape() (rune, error) {
	if p.pos+4 > len(p.data) {
		return 0, fmt.Errorf("truncated \\u escape")
	}
	hex := string(p.data[p.pos : p.pos+4])
	p.pos += 4
	n, err := strconv.ParseUint(hex, 16, 32)
	if err != nil {
		return 0, fmt.Errorf("invalid \\u escape")
	}
	r := rune(n)
	if r >= 0xd800 && r <= 0xdbff {
		// High surrogate: a low surrogate must follow.
		if p.pos+6 > len(p.data) || p.data[p.pos] != '\\' || p.data[p.pos+1] != 'u' {
			return 0, fmt.Errorf("unpaired surrogate")
		}
		p.pos += 2
		hex2 := string(p.data[p.pos : p.pos+4])
		p.pos += 4
		n2, err := strconv.ParseUint(hex2, 16, 32)
		if err != nil {
			return 0, fmt.Errorf("invalid low surrogate")
		}
		lo := rune(n2)
		if lo < 0xdc00 || lo > 0xdfff {
			return 0, fmt.Errorf("unpaired surrogate")
		}
		r = 0x10000 + ((r - 0xd800) << 10) + (lo - 0xdc00)
	} else if r >= 0xdc00 && r <= 0xdfff {
		return 0, fmt.Errorf("unpaired surrogate")
	}
	return r, nil
}

func (p *jsonParser) number() (any, error) {
	start := p.pos
	if p.pos < len(p.data) && p.data[p.pos] == '-' {
		p.pos++
	}
	if p.pos >= len(p.data) {
		return nil, fmt.Errorf("invalid number")
	}
	if p.data[p.pos] == '0' {
		p.pos++
	} else if p.data[p.pos] >= '1' && p.data[p.pos] <= '9' {
		for p.pos < len(p.data) && p.data[p.pos] >= '0' && p.data[p.pos] <= '9' {
			p.pos++
		}
	} else {
		return nil, fmt.Errorf("invalid number")
	}
	if p.pos < len(p.data) && p.data[p.pos] == '.' {
		p.pos++
		if p.pos >= len(p.data) || p.data[p.pos] < '0' || p.data[p.pos] > '9' {
			return nil, fmt.Errorf("invalid number fraction")
		}
		for p.pos < len(p.data) && p.data[p.pos] >= '0' && p.data[p.pos] <= '9' {
			p.pos++
		}
	}
	if p.pos < len(p.data) && (p.data[p.pos] == 'e' || p.data[p.pos] == 'E') {
		p.pos++
		if p.pos < len(p.data) && (p.data[p.pos] == '+' || p.data[p.pos] == '-') {
			p.pos++
		}
		if p.pos >= len(p.data) || p.data[p.pos] < '0' || p.data[p.pos] > '9' {
			return nil, fmt.Errorf("invalid number exponent")
		}
		for p.pos < len(p.data) && p.data[p.pos] >= '0' && p.data[p.pos] <= '9' {
			p.pos++
		}
	}
	return JSONNumber(string(p.data[start:p.pos])), nil
}
