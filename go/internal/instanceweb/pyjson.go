package instanceweb

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

// OMap is an insertion-ordered string-keyed map: the Go stand-in for a
// Python dict whose key order is observable (session cookies are
// re-serialized after edits, so order must survive a round trip).
type OMap struct {
	keys []string
	vals map[string]any
}

func NewOMap() *OMap { return &OMap{vals: map[string]any{}} }

func (m *OMap) Get(k string) (any, bool) {
	if m == nil {
		return nil, false
	}
	v, ok := m.vals[k]
	return v, ok
}

// Value returns the value or nil (dict.get).
func (m *OMap) Value(k string) any { v, _ := m.Get(k); return v }

// Str returns the value when it is a string, else "".
func (m *OMap) Str(k string) string {
	s, _ := m.Value(k).(string)
	return s
}

// Set mirrors d[k] = v: existing keys keep their position.
func (m *OMap) Set(k string, v any) {
	if _, ok := m.vals[k]; !ok {
		m.keys = append(m.keys, k)
	}
	m.vals[k] = v
}

// SetDefault mirrors dict.setdefault.
func (m *OMap) SetDefault(k string, v any) any {
	if old, ok := m.vals[k]; ok {
		return old
	}
	m.Set(k, v)
	return v
}

// Pop mirrors dict.pop(k, None).
func (m *OMap) Pop(k string) any {
	v, ok := m.vals[k]
	if !ok {
		return nil
	}
	delete(m.vals, k)
	for i, key := range m.keys {
		if key == k {
			m.keys = append(m.keys[:i:i], m.keys[i+1:]...)
			break
		}
	}
	return v
}

func (m *OMap) Keys() []string {
	if m == nil {
		return nil
	}
	return append([]string(nil), m.keys...)
}

func (m *OMap) Len() int {
	if m == nil {
		return 0
	}
	return len(m.keys)
}

// Copy mirrors dict(d).
func (m *OMap) Copy() *OMap {
	c := NewOMap()
	if m == nil {
		return c
	}
	for _, k := range m.keys {
		c.Set(k, m.vals[k])
	}
	return c
}

// Map exposes a plain map view for templates.
func (m *OMap) Map() map[string]any {
	out := map[string]any{}
	if m == nil {
		return out
	}
	for k, v := range m.vals {
		out[k] = v
	}
	return out
}

// pyJSON encodes like Python json.dumps. compact=false gives the default
// separators (", ", ": ") with ensure_ascii=True and sorted keys (Jinja's
// tojson); compact=true gives itsdangerous' _CompactJSON (",", ":",
// ensure_ascii=False, insertion order).
func pyJSON(v any, ascii bool) ([]byte, error) {
	var b bytes.Buffer
	e := pyEncoder{ascii: ascii, sortKeys: ascii, sep: ",", kv: ":"}
	if ascii {
		e.sep, e.kv = ", ", ": "
	}
	if err := e.encode(&b, v); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

type pyEncoder struct {
	ascii    bool
	sortKeys bool
	sep, kv  string
}

func (e pyEncoder) encode(b *bytes.Buffer, v any) error {
	switch x := v.(type) {
	case nil:
		b.WriteString("null")
	case bool:
		if x {
			b.WriteString("true")
		} else {
			b.WriteString("false")
		}
	case string:
		e.str(b, x)
	case Safe:
		e.str(b, string(x))
	case int:
		b.WriteString(strconv.Itoa(x))
	case int64:
		b.WriteString(strconv.FormatInt(x, 10))
	case float64:
		if math.IsNaN(x) {
			b.WriteString("NaN")
		} else if math.IsInf(x, 1) {
			b.WriteString("Infinity")
		} else if math.IsInf(x, -1) {
			b.WriteString("-Infinity")
		} else {
			b.WriteString(pyFloatRepr(x))
		}
	case json.Number:
		b.WriteString(string(x))
	case *OMap:
		keys := x.Keys()
		if e.sortKeys {
			sort.Strings(keys)
		}
		b.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				b.WriteString(e.sep)
			}
			e.str(b, k)
			b.WriteString(e.kv)
			if err := e.encode(b, x.vals[k]); err != nil {
				return err
			}
		}
		b.WriteByte('}')
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		b.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				b.WriteString(e.sep)
			}
			e.str(b, k)
			b.WriteString(e.kv)
			if err := e.encode(b, x[k]); err != nil {
				return err
			}
		}
		b.WriteByte('}')
	case []any:
		b.WriteByte('[')
		for i, item := range x {
			if i > 0 {
				b.WriteString(e.sep)
			}
			if err := e.encode(b, item); err != nil {
				return err
			}
		}
		b.WriteByte(']')
	case []string:
		b.WriteByte('[')
		for i, item := range x {
			if i > 0 {
				b.WriteString(e.sep)
			}
			e.str(b, item)
		}
		b.WriteByte(']')
	default:
		return fmt.Errorf("pyjson: unsupported %T", v)
	}
	return nil
}

func (e pyEncoder) str(b *bytes.Buffer, s string) {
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
			case r < 0x20:
				fmt.Fprintf(b, `\u%04x`, r)
			case e.ascii && r > 0x7e:
				if r == 0x7f {
					b.WriteRune(r)
				} else if r > 0xffff {
					r -= 0x10000
					fmt.Fprintf(b, `\u%04x\u%04x`, 0xd800+(r>>10), 0xdc00+(r&0x3ff))
				} else {
					fmt.Fprintf(b, `\u%04x`, r)
				}
			default:
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
}

// pyFloatRepr mirrors Python float.__repr__ (shortest round-trip digits,
// scientific notation when the exponent is < -4 or >= 16).
func pyFloatRepr(f float64) string {
	if f == 0 {
		if math.Signbit(f) {
			return "-0.0"
		}
		return "0.0"
	}
	es := strconv.FormatFloat(f, 'e', -1, 64) // d.ddde±XX
	mant, expText, _ := strings.Cut(es, "e")
	exp, _ := strconv.Atoi(expText)
	neg := strings.HasPrefix(mant, "-")
	mant = strings.TrimPrefix(mant, "-")
	digits := strings.Replace(mant, ".", "", 1)
	sign := ""
	if neg {
		sign = "-"
	}
	if exp < -4 || exp >= 16 {
		m := digits[:1]
		if len(digits) > 1 {
			m += "." + digits[1:]
		}
		es := "+"
		if exp < 0 {
			es = "-"
			exp = -exp
		}
		return fmt.Sprintf("%s%se%s%02d", sign, m, es, exp)
	}
	if exp < 0 {
		return sign + "0." + strings.Repeat("0", -exp-1) + digits
	}
	if len(digits) <= exp+1 {
		return sign + digits + strings.Repeat("0", exp+1-len(digits)) + ".0"
	}
	return sign + digits[:exp+1] + "." + digits[exp+1:]
}

// parsePyJSON decodes JSON keeping object key order (objects become
// *OMap); integers become int64, other numbers float64, matching what
// Python's json.loads yields for session payloads.
func parsePyJSON(data []byte) (any, error) {
	if !utf8.Valid(data) {
		return nil, fmt.Errorf("pyjson: invalid utf-8")
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	v, err := parseValue(d)
	if err != nil {
		return nil, err
	}
	if _, err := d.Token(); err == nil {
		return nil, fmt.Errorf("pyjson: trailing data")
	}
	return v, nil
}

func parseValue(d *json.Decoder) (any, error) {
	tok, err := d.Token()
	if err != nil {
		return nil, err
	}
	switch t := tok.(type) {
	case json.Delim:
		switch t {
		case '{':
			m := NewOMap()
			for d.More() {
				kt, err := d.Token()
				if err != nil {
					return nil, err
				}
				k, ok := kt.(string)
				if !ok {
					return nil, fmt.Errorf("pyjson: key")
				}
				v, err := parseValue(d)
				if err != nil {
					return nil, err
				}
				m.Set(k, v)
			}
			if _, err := d.Token(); err != nil {
				return nil, err
			}
			return m, nil
		case '[':
			var out []any
			for d.More() {
				v, err := parseValue(d)
				if err != nil {
					return nil, err
				}
				out = append(out, v)
			}
			if _, err := d.Token(); err != nil {
				return nil, err
			}
			if out == nil {
				out = []any{}
			}
			return out, nil
		}
	case json.Number:
		if n, err := strconv.ParseInt(string(t), 10, 64); err == nil {
			return n, nil
		}
		f, err := strconv.ParseFloat(string(t), 64)
		if err != nil {
			return nil, err
		}
		return f, nil
	case string, bool, nil:
		return t, nil
	}
	return nil, fmt.Errorf("pyjson: unexpected token")
}

// toInt64 coerces decoded JSON / SQLite numbers.
func toInt64(v any) (int64, bool) {
	switch x := v.(type) {
	case int64:
		return x, true
	case int:
		return int64(x), true
	case float64:
		if x == math.Trunc(x) {
			return int64(x), true
		}
	case bool:
		if x {
			return 1, true
		}
		return 0, true
	}
	return 0, false
}
