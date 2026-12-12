package modproxy

// Python value semantics the proxy depends on: str()/repr() of decoded JSON
// values (session fingerprint), int() and str.isdigit() of kv strings,
// str.strip()/str.lower() of latin-1 decoded header values.

import (
	"errors"
	"math"
	"math/big"
	"strconv"
	"strings"
)

// PyStr is Python str(v) of a LoadsJSON value as code points.
func PyStr(v any) []rune {
	if s, ok := v.(string); ok {
		rs, _ := runesWTF8(s)
		return rs
	}
	var b []rune
	return pyRepr(b, v)
}

func pyRepr(b []rune, v any) []rune {
	switch t := v.(type) {
	case nil:
		return append(b, []rune("None")...)
	case bool:
		if t {
			return append(b, []rune("True")...)
		}
		return append(b, []rune("False")...)
	case Number:
		if t.Float {
			return append(b, []rune(PyFloatRepr(t.F))...)
		}
		return append(b, []rune(t.Text)...)
	case string:
		rs, _ := runesWTF8(t)
		return pyStrRepr(b, rs)
	case []any:
		b = append(b, '[')
		for i, x := range t {
			if i > 0 {
				b = append(b, ',', ' ')
			}
			b = pyRepr(b, x)
		}
		return append(b, ']')
	case *Object:
		b = append(b, '{')
		for i, k := range t.Keys {
			if i > 0 {
				b = append(b, ',', ' ')
			}
			rs, _ := runesWTF8(k)
			b = pyStrRepr(b, rs)
			b = append(b, ':', ' ')
			b = pyRepr(b, t.Vals[i])
		}
		return append(b, '}')
	}
	return b
}

// pyStrRepr is repr(str) (unicode_repr).
func pyStrRepr(b []rune, rs []rune) []rune {
	q := '\''
	hasS, hasD := false, false
	for _, r := range rs {
		if r == '\'' {
			hasS = true
		} else if r == '"' {
			hasD = true
		}
	}
	if hasS && !hasD {
		q = '"'
	}
	const hx = "0123456789abcdef"
	b = append(b, q)
	for _, r := range rs {
		switch {
		case r == q || r == '\\':
			b = append(b, '\\', r)
		case r == '\t':
			b = append(b, '\\', 't')
		case r == '\n':
			b = append(b, '\\', 'n')
		case r == '\r':
			b = append(b, '\\', 'r')
		case r < 0x20 || r == 0x7F:
			b = append(b, '\\', 'x', rune(hx[r>>4]), rune(hx[r&15]))
		case r < 0x7F:
			b = append(b, r)
		case isPrintable(r):
			b = append(b, r)
		case r <= 0xFF:
			b = append(b, '\\', 'x', rune(hx[r>>4]), rune(hx[r&15]))
		case r <= 0xFFFF:
			b = append(b, '\\', 'u', rune(hx[r>>12&15]), rune(hx[r>>8&15]), rune(hx[r>>4&15]), rune(hx[r&15]))
		default:
			b = append(b, '\\', 'U')
			for s := 28; s >= 0; s -= 4 {
				b = append(b, rune(hx[r>>uint(s)&15]))
			}
		}
	}
	return append(b, q)
}

// PyFloatRepr is repr(float): shortest round-trip digits, fixed notation
// for decimal exponents in [-4, 16), otherwise d.ddde±XX.
func PyFloatRepr(f float64) string {
	switch {
	case math.IsInf(f, 1):
		return "inf"
	case math.IsInf(f, -1):
		return "-inf"
	case math.IsNaN(f):
		return "nan"
	}
	s := strconv.FormatFloat(f, 'e', -1, 64) // -d.dddde±XX
	neg := strings.HasPrefix(s, "-")
	s = strings.TrimPrefix(s, "-")
	mant, expS, _ := strings.Cut(s, "e")
	exp, _ := strconv.Atoi(expS)
	digits := strings.Replace(mant, ".", "", 1)
	var out string
	if exp >= -4 && exp < 16 {
		if exp >= 0 {
			if len(digits) <= exp+1 {
				out = digits + strings.Repeat("0", exp+1-len(digits)) + ".0"
			} else {
				out = digits[:exp+1] + "." + digits[exp+1:]
			}
		} else {
			out = "0." + strings.Repeat("0", -exp-1) + digits
		}
	} else {
		m := digits[:1]
		if len(digits) > 1 {
			m += "." + digits[1:]
		}
		sign := "+"
		if exp < 0 {
			sign = "-"
			exp = -exp
		}
		e := strconv.Itoa(exp)
		if len(e) < 2 {
			e = "0" + e
		}
		out = m + "e" + sign + e
	}
	if neg {
		out = "-" + out
	}
	return out
}

// errPyInt is int()'s ValueError.
var errPyInt = errors.New("modproxy: invalid literal for int()")

// PyIsDigit is str.isdigit().
func PyIsDigit(s string) bool {
	rs, ok := runesWTF8(s)
	if !ok || len(rs) == 0 {
		return false
	}
	for _, r := range rs {
		if !isPyDigit(r) {
			return false
		}
	}
	return true
}

// PyInt is int(s) for a str (base 10): Unicode whitespace strip, optional
// sign, Unicode decimal digits with single underscores between digits, and
// the 4300-digit limit.
func PyInt(s string) (*big.Int, error) {
	rs, ok := runesWTF8(s)
	if !ok {
		return nil, errPyInt
	}
	rs = stripSpace(rs)
	neg := false
	if len(rs) > 0 && (rs[0] == '+' || rs[0] == '-') {
		neg = rs[0] == '-'
		rs = rs[1:]
	}
	if len(rs) == 0 {
		return nil, errPyInt
	}
	var digits []byte
	prevUnderscore := true // leading underscore is invalid
	for _, r := range rs {
		if r == '_' {
			if prevUnderscore {
				return nil, errPyInt
			}
			prevUnderscore = true
			continue
		}
		d, ok := pyDecimal(r)
		if !ok {
			return nil, errPyInt
		}
		digits = append(digits, byte('0'+d))
		prevUnderscore = false
	}
	if prevUnderscore {
		return nil, errPyInt
	}
	if len(digits) > maxIntDigits {
		return nil, errPyInt
	}
	v, _ := new(big.Int).SetString(string(digits), 10)
	if neg {
		v.Neg(v)
	}
	return v, nil
}

func stripSpace(rs []rune) []rune {
	a, b := 0, len(rs)
	for a < b && isSpace(rs[a]) {
		a++
	}
	for b > a && isSpace(rs[b-1]) {
		b--
	}
	return rs[a:b]
}

// latin1 decodes header bytes the way Starlette does.
func latin1(b string) []rune {
	out := make([]rune, len(b))
	for i := 0; i < len(b); i++ {
		out[i] = rune(b[i])
	}
	return out
}

// latin1Lower is Python str.lower() of latin-1 decoded bytes, as a string.
func latin1Lower(b string) string {
	return string(pyLower(latin1(b)))
}

// pyStripString is str.strip() of latin-1 decoded bytes, re-encoded UTF-8.
func pyStripLatin1(b string) string {
	return string(stripSpace(latin1(b)))
}
