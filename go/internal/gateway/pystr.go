package gateway

import (
	"math"
	"strconv"
	"strings"
	"unicode"
)

// Python str semantics used by the gateway CLI parsers. The original module is
// Python 3; its regexes run on str (Unicode \s, \d, \w) and its helpers use
// str.strip/split/splitlines. RE2 classes are ASCII, so the Python classes are
// spelled out here.

// PySpace is the regexp class body of Python's Unicode \s (str.isspace()).
const PySpace = `\t\n\x0b\x0c\r\x1c-\x1f \x{85}\x{a0}\x{1680}\x{2000}-\x{200a}\x{2028}\x{2029}\x{202f}\x{205f}\x{3000}`

// IsPySpace reports str.isspace() for one code point.
func IsPySpace(r rune) bool {
	switch {
	case r >= '\t' && r <= '\r', r >= 0x1c && r <= 0x1f, r == ' ', r == 0x85, r == 0xa0, r == 0x1680,
		r >= 0x2000 && r <= 0x200a, r == 0x2028, r == 0x2029, r == 0x202f, r == 0x205f, r == 0x3000:
		return true
	}
	return false
}

// IsPyWord reports whether r matches Python's Unicode \w (str.isalnum() or "_").
func IsPyWord(r rune) bool {
	return r == '_' || unicode.IsLetter(r) || unicode.IsNumber(r)
}

// PyStrip is str.strip() with no arguments.
func PyStrip(s string) string { return strings.TrimFunc(s, IsPySpace) }

// PySplit is str.split() with no arguments.
func PySplit(s string) []string { return strings.FieldsFunc(s, IsPySpace) }

func isLineBreak(r rune) bool {
	switch r {
	case '\n', '\r', 0x0b, 0x0c, 0x1c, 0x1d, 0x1e, 0x85, 0x2028, 0x2029:
		return true
	}
	return false
}

// PySplitlines is str.splitlines() (keepends=False).
func PySplitlines(s string) []string {
	var out []string
	rs := []rune(s)
	start := 0
	for i := 0; i < len(rs); i++ {
		if !isLineBreak(rs[i]) {
			continue
		}
		out = append(out, string(rs[start:i]))
		if rs[i] == '\r' && i+1 < len(rs) && rs[i+1] == '\n' {
			i++
		}
		start = i + 1
	}
	if start < len(rs) {
		out = append(out, string(rs[start:]))
	}
	return out
}

// decimalDigit maps a Unicode decimal digit (category Nd) to its value.
func decimalDigit(r rune) (int, bool) {
	if r >= '0' && r <= '9' {
		return int(r - '0'), true
	}
	if !unicode.Is(unicode.Nd, r) {
		return 0, false
	}
	// Nd code points come in contiguous runs of ten starting at zero.
	k := 0
	for c := r - 1; unicode.Is(unicode.Nd, c); c-- {
		k++
	}
	return k % 10, true
}

// asciiNumeric mirrors CPython's numeric-to-ASCII transform used by int(),
// float() and Decimal(): Unicode whitespace becomes ' ', Unicode decimal digits
// become ASCII; any other non-ASCII character makes the text invalid.
func asciiNumeric(s string) (string, bool) {
	var b strings.Builder
	for _, r := range s {
		switch {
		case IsPySpace(r):
			b.WriteByte(' ')
		case r < 128:
			b.WriteRune(r)
		default:
			d, ok := decimalDigit(r)
			if !ok {
				return "", false
			}
			b.WriteByte(byte('0' + d))
		}
	}
	return strings.Trim(b.String(), " "), true
}

// PyFloatRepr is Python's repr(float).
func PyFloatRepr(f float64) string {
	switch {
	case math.IsNaN(f):
		return "nan"
	case math.IsInf(f, 1):
		return "inf"
	case math.IsInf(f, -1):
		return "-inf"
	}
	e := strconv.FormatFloat(f, 'e', -1, 64) // d.ddde±XX
	sign := ""
	if e[0] == '-' {
		sign, e = "-", e[1:]
	}
	mant, expS, _ := strings.Cut(e, "e")
	exp, _ := strconv.Atoi(expS)
	digits := strings.Replace(mant, ".", "", 1)
	if exp < -4 || exp >= 16 {
		m := digits[:1]
		if len(digits) > 1 {
			m += "." + digits[1:]
		}
		es := strconv.Itoa(abs(exp))
		if len(es) < 2 {
			es = "0" + es
		}
		if exp < 0 {
			return sign + m + "e-" + es
		}
		return sign + m + "e+" + es
	}
	if exp >= 0 {
		if len(digits) <= exp+1 {
			return sign + digits + strings.Repeat("0", exp+1-len(digits)) + ".0"
		}
		return sign + digits[:exp+1] + "." + digits[exp+1:]
	}
	return sign + "0." + strings.Repeat("0", -exp-1) + digits
}

func abs(i int) int {
	if i < 0 {
		return -i
	}
	return i
}

// underscoresBetweenDigits enforces the float()/int() literal rule: single
// underscores only between digits. It returns the text without underscores.
func underscoresBetweenDigits(s string) (string, bool) {
	if !strings.Contains(s, "_") {
		return s, true
	}
	for i := 0; i < len(s); i++ {
		if s[i] != '_' {
			continue
		}
		if i == 0 || i+1 >= len(s) || !isASCIIDigit(s[i-1]) || !isASCIIDigit(s[i+1]) {
			return "", false
		}
	}
	return strings.ReplaceAll(s, "_", ""), true
}

func isASCIIDigit(c byte) bool { return c >= '0' && c <= '9' }

// PyFloat is Python float(str). ok is false where Python raises ValueError.
func PyFloat(s string) (float64, bool) {
	t, ok := asciiNumeric(s)
	if !ok || t == "" {
		return 0, false
	}
	body := t
	neg := false
	if body[0] == '+' || body[0] == '-' {
		neg = body[0] == '-'
		body = body[1:]
	}
	switch strings.ToLower(body) {
	case "inf", "infinity":
		if neg {
			return math.Inf(-1), true
		}
		return math.Inf(1), true
	case "nan":
		return math.NaN(), true
	}
	body, ok = underscoresBetweenDigits(body)
	if !ok || !validFloatLiteral(body) {
		return 0, false
	}
	f, err := strconv.ParseFloat(body, 64)
	if err != nil {
		if ne, isNum := err.(*strconv.NumError); !isNum || ne.Err != strconv.ErrRange {
			return 0, false
		}
	}
	if neg {
		f = -f
	}
	return f, true
}

// validFloatLiteral: digits [. digits] | . digits, optional e[+-]digits.
func validFloatLiteral(s string) bool {
	i, n := 0, len(s)
	intDigits := 0
	for i < n && isASCIIDigit(s[i]) {
		i, intDigits = i+1, intDigits+1
	}
	frac := 0
	if i < n && s[i] == '.' {
		i++
		for i < n && isASCIIDigit(s[i]) {
			i, frac = i+1, frac+1
		}
	}
	if intDigits+frac == 0 {
		return false
	}
	if i < n && (s[i] == 'e' || s[i] == 'E') {
		i++
		if i < n && (s[i] == '+' || s[i] == '-') {
			i++
		}
		ed := 0
		for i < n && isASCIIDigit(s[i]) {
			i, ed = i+1, ed+1
		}
		if ed == 0 {
			return false
		}
	}
	return i == n
}

// runeLen is len(str) in code points.
func runeLen(s string) int { return len([]rune(s)) }
