package idecodexsetup

import (
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	maxDepth     = 512
	maxIntDigits = 4300 // Python int max_str_digits (all digits, sign excluded)
)

// strictJSON validates one RFC 8259 JSON text before any other guard:
// valid UTF-8, no NaN/Infinity, no lone surrogate escape, nesting <= 512,
// and no integer token longer than Python's 4300-digit limit. The source
// json.loads accepts the first four (declared delta D1) and raises for the
// last (identical: default preferences).
func strictJSON(s string) bool {
	if !utf8.ValidString(s) || !json.Valid([]byte(s)) {
		return false
	}
	depth := 0
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '"':
			for i++; i < len(s) && s[i] != '"'; i++ {
				if s[i] != '\\' {
					continue
				}
				i++
				if s[i] != 'u' {
					continue
				}
				r, _ := strconv.ParseUint(s[i+1:i+5], 16, 32)
				i += 4
				switch {
				case r >= 0xDC00 && r <= 0xDFFF:
					return false
				case r >= 0xD800 && r <= 0xDBFF:
					if i+6 >= len(s) || s[i+1] != '\\' || s[i+2] != 'u' {
						return false
					}
					r2, _ := strconv.ParseUint(s[i+3:i+7], 16, 32)
					if r2 < 0xDC00 || r2 > 0xDFFF {
						return false
					}
					i += 6
				}
			}
		case c == '{' || c == '[':
			if depth++; depth > maxDepth {
				return false
			}
		case c == '}' || c == ']':
			depth--
		case c == '-' || c >= '0' && c <= '9':
			j := i
			if c == '-' {
				j++
			}
			k := j
			for k < len(s) && s[k] >= '0' && s[k] <= '9' {
				k++
			}
			isInt := k >= len(s) || !strings.ContainsRune(".eE", rune(s[k]))
			if isInt && k-j > maxIntDigits {
				return false
			}
			for k < len(s) && strings.ContainsRune("0123456789.eE+-", rune(s[k])) {
				k++
			}
			i = k - 1
		}
	}
	return true
}

// pyString is Python json.dumps of a str (ensure_ascii as given).
func pyString(s string, ensureASCII bool) string {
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
			case r < 0x20 || ensureASCII && r >= 0x7f && r < 0x10000:
				b.WriteString(`\u` + hex4(r))
			case ensureASCII && r >= 0x10000:
				v := r - 0x10000
				b.WriteString(`\u` + hex4(0xD800+(v>>10)) + `\u` + hex4(0xDC00+(v&0x3FF)))
			default:
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
	return b.String()
}

func hex4(r rune) string {
	h := strconv.FormatInt(int64(r), 16)
	return strings.Repeat("0", 4-len(h)) + h
}

// errURL is the source urlsplit ValueError (and D2 refusals).
var errURL = errors.New("idecodexsetup: gateway public URL refused")

// httpsGatewayOK is the connection_status URL predicate over Python 3.13
// urllib.parse.urlsplit: scheme https, a hostname, no username/password
// (truthiness), no query or fragment (truthiness). D2: any non-ASCII byte or
// any bracket in the netloc is refused (errURL) instead of IPv6/NFKC parsing;
// mismatched brackets are the source ValueError as well.
func httpsGatewayOK(raw string) (bool, error) {
	for i := 0; i < len(raw); i++ {
		if raw[i] >= 0x80 {
			return false, errURL
		}
	}
	url := strings.TrimLeft(raw, "\x00\x01\x02\x03\x04\x05\x06\x07\x08\t\n\x0b\x0c\r\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f ")
	url = strings.NewReplacer("\t", "", "\r", "", "\n", "").Replace(url)
	scheme := ""
	if i := strings.IndexByte(url, ':'); i > 0 && (url[0] >= 'a' && url[0] <= 'z' || url[0] >= 'A' && url[0] <= 'Z') {
		ok := true
		for _, c := range []byte(url[:i]) {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '+' || c == '-' || c == '.') {
				ok = false
				break
			}
		}
		if ok {
			scheme, url = strings.ToLower(url[:i]), url[i+1:]
		}
	}
	netloc := ""
	if strings.HasPrefix(url, "//") {
		end := len(url)
		for _, d := range "/?#" {
			if k := strings.IndexRune(url[2:], d); k >= 0 && k+2 < end {
				end = k + 2
			}
		}
		netloc, url = url[2:end], url[end:]
		if strings.ContainsAny(netloc, "[]") {
			return false, errURL
		}
	}
	fragment, query := "", ""
	if k := strings.IndexByte(url, '#'); k >= 0 {
		url, fragment = url[:k], url[k+1:]
	}
	if k := strings.IndexByte(url, '?'); k >= 0 {
		query = url[k+1:]
	}
	username, password := "", ""
	hostinfo := netloc
	if k := strings.LastIndexByte(netloc, '@'); k >= 0 {
		userinfo := netloc[:k]
		hostinfo = netloc[k+1:]
		username = userinfo
		if c := strings.IndexByte(userinfo, ':'); c >= 0 {
			username, password = userinfo[:c], userinfo[c+1:]
		}
	}
	hostname := hostinfo
	if c := strings.IndexByte(hostinfo, ':'); c >= 0 {
		hostname = hostinfo[:c]
	}
	return scheme == "https" && hostname != "" && username == "" && password == "" && query == "" && fragment == "", nil
}
