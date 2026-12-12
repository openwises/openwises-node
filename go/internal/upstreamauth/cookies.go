package upstreamauth

import (
	"regexp"
	"strconv"
	"strings"
)

// Port of the CPython 3.13 http.cookies.SimpleCookie.load parser for the
// native sign-in Set-Cookie headers (BaseCookie.__parse_string, Morsel
// validation, _unquote). Only the resulting name=value pairs are used.

const (
	cookieWS        = `[ \t\n\r\f\v]`
	cookieWord      = `0-9A-Za-z_`
	legalKeyChars   = cookieWord + `!#%&'~_` + "`" + `><@,:/\$\*\+\-\.\^\|\)\(\?\}\{\=`
	legalValueChars = legalKeyChars + `\[\]`
)

var cookiePattern = regexp.MustCompile(`^` + cookieWS + `*` +
	`([` + legalKeyChars + `]+?)` +
	`(` + cookieWS + `*=` + cookieWS + `*` +
	`("(?:[^\\"]|\\.)*"` +
	`|[` + cookieWord + `]{3},` + cookieWS + `[` + cookieWord + `0-9 \t\n\r\f\v-]{9,11}` + cookieWS + `[0-9:]{8}` + cookieWS + `GMT` +
	`|[` + legalValueChars + `]*)` +
	`)?` + cookieWS + `*(` + cookieWS + `+|;|$)`)

var legalKey = regexp.MustCompile("^[A-Za-z0-9!#$%&'*+\\-.^_`|~:]+$")

var cookieReserved = map[string]bool{"expires": true, "path": true, "comment": true, "domain": true,
	"max-age": true, "secure": true, "httponly": true, "version": true, "samesite": true}
var cookieFlags = map[string]bool{"secure": true, "httponly": true}

var unquoteRe = regexp.MustCompile(`\\(?:([0-3][0-7][0-7])|(.))`)

func cookieUnquote(s string) string {
	if len(runes(s)) < 2 || s[0] != '"' || s[len(s)-1] != '"' {
		return s
	}
	s = s[1 : len(s)-1]
	return unquoteRe.ReplaceAllStringFunc(s, func(m string) string {
		sub := unquoteRe.FindStringSubmatch(m)
		if sub[1] != "" {
			n, _ := strconv.ParseInt(sub[1], 8, 32)
			return string(rune(n))
		}
		return sub[2]
	})
}

// CookieJar is the ordered SimpleCookie result: name -> value.
type CookieJar struct {
	names []string
	vals  map[string]string
}

// NewCookieJar returns an empty jar.
func NewCookieJar() *CookieJar { return &CookieJar{vals: map[string]string{}} }

// Empty is `not jar`.
func (j *CookieJar) Empty() bool { return len(j.names) == 0 }

// Header is "; ".join(f"{k}={v.value}").
func (j *CookieJar) Header() string {
	parts := make([]string, len(j.names))
	for i, n := range j.names {
		parts[i] = n + "=" + j.vals[n]
	}
	return strings.Join(parts, "; ")
}

// Load is SimpleCookie.load(header). A CookieError is returned as
// *PyError{"CookieError"} after any earlier pairs of the same header were set.
func (j *CookieJar) Load(str string) error {
	type item struct {
		attr       bool
		key, value string
		hasValue   bool
	}
	var items []item
	seen := false
	i, n := 0, len(str)
	for 0 <= i && i < n {
		m := cookiePattern.FindStringSubmatchIndex(str[i:])
		if m == nil {
			break
		}
		key := str[i+m[2] : i+m[3]]
		hasVal := m[6] >= 0
		val := ""
		if hasVal {
			val = str[i+m[6] : i+m[7]]
		}
		i += m[1]
		lower := pyLower(key)
		switch {
		case key[0] == '$':
			if !seen {
				continue
			}
			items = append(items, item{true, key[1:], val, hasVal})
		case cookieReserved[lower]:
			if !seen {
				return nil
			}
			if !hasVal {
				if !cookieFlags[lower] {
					return nil
				}
				items = append(items, item{true, key, "", false})
			} else {
				items = append(items, item{true, key, cookieUnquote(val), true})
			}
		case hasVal:
			items = append(items, item{false, key, cookieUnquote(val), true})
			seen = true
		default:
			return nil
		}
	}
	for _, it := range items {
		if it.attr {
			if !cookieReserved[pyLower(it.key)] {
				return &PyError{"CookieError"}
			}
			continue // attributes do not affect the joined value
		}
		if !legalKey.MatchString(it.key) {
			return &PyError{"CookieError"}
		}
		if _, ok := j.vals[it.key]; !ok {
			j.names = append(j.names, it.key)
		}
		j.vals[it.key] = it.value
	}
	return nil
}
