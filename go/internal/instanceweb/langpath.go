package instanceweb

import (
	"strings"
	"unicode/utf8"

	"openwises/platform/internal/nodeidentity"
)

// pyUnquote mirrors urllib.parse.unquote (UTF-8, errors="replace"):
// valid %XX escapes decode to bytes, malformed ones stay literal, and the
// byte string is decoded with U+FFFD for invalid sequences.
func pyUnquote(s string) string {
	if !strings.Contains(s, "%") {
		return s
	}
	var out []byte
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) && isHex(s[i+1]) && isHex(s[i+2]) {
			out = append(out, unhex(s[i+1])<<4|unhex(s[i+2]))
			i += 2
			continue
		}
		out = append(out, s[i])
	}
	return decodeReplace(out)
}

func decodeReplace(b []byte) string {
	if utf8.Valid(b) {
		return string(b)
	}
	var sb strings.Builder
	for len(b) > 0 {
		r, n := utf8.DecodeRune(b)
		if r == utf8.RuneError && n <= 1 {
			sb.WriteRune(utf8.RuneError)
			b = b[1:]
			continue
		}
		sb.WriteRune(r)
		b = b[n:]
	}
	return sb.String()
}

func isHex(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

func unhex(c byte) byte {
	switch {
	case c >= '0' && c <= '9':
		return c - '0'
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10
	}
	return c - 'A' + 10
}

type splitURL struct{ scheme, netloc, path, query, fragment string }

const schemeChars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+-."

// pyURLSplit mirrors urllib.parse.urlsplit for inputs without control
// characters (callers reject those first). ok=false where Python raises
// ValueError (unbalanced IPv6 brackets in the netloc).
func pyURLSplit(url string) (splitURL, bool) {
	url = strings.TrimLeft(url, "\x00\x01\x02\x03\x04\x05\x06\x07\x08\t\n\x0b\x0c\r\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f ")
	var p splitURL
	if i := strings.IndexByte(url, ':'); i > 0 {
		cand := url[:i]
		valid := (cand[0] >= 'a' && cand[0] <= 'z' || cand[0] >= 'A' && cand[0] <= 'Z')
		for j := 0; valid && j < len(cand); j++ {
			if !strings.ContainsRune(schemeChars, rune(cand[j])) {
				valid = false
			}
		}
		if valid {
			p.scheme = strings.ToLower(cand)
			url = url[i+1:]
		}
	}
	if strings.HasPrefix(url, "//") {
		rest := url[2:]
		end := len(rest)
		for _, c := range "/?#" {
			if k := strings.IndexRune(rest, c); k >= 0 && k < end {
				end = k
			}
		}
		p.netloc, url = rest[:end], rest[end:]
		if strings.Contains(p.netloc, "[") != strings.Contains(p.netloc, "]") {
			return p, false
		}
	}
	if k := strings.IndexByte(url, '#'); k >= 0 {
		url, p.fragment = url[:k], url[k+1:]
	}
	if k := strings.IndexByte(url, '?'); k >= 0 {
		url, p.query = url[:k], url[k+1:]
	}
	p.path = url
	return p, true
}

// pyParseQSLKeys mirrors the keys of urllib.parse.parse_qsl(query)
// (keep_blank_values=False: pairs without "=" or with an empty value are
// dropped).
func pyParseQSLKeys(query string) []string {
	var keys []string
	for _, part := range strings.Split(query, "&") {
		if part == "" {
			continue
		}
		name, value, ok := strings.Cut(part, "=")
		if !ok || value == "" {
			continue
		}
		keys = append(keys, pyUnquote(strings.ReplaceAll(name, "+", " ")))
	}
	return keys
}

func hasControl(s string) bool {
	for _, r := range s {
		if r < 32 || r == 127 {
			return true
		}
	}
	return false
}

// languageReturnPath mirrors web._language_return_path: keep language
// changes on the configured site without echoing auth material.
func languageReturnPath(value, baseURL string) string {
	if len([]rune(value)) > 4096 {
		return "/"
	}
	decoded := value
	for i := 0; i < 3; i++ {
		if hasControl(decoded) || strings.Contains(decoded, `\`) {
			return "/"
		}
		next := pyUnquote(decoded)
		if next == decoded {
			break
		}
		decoded = next
	}
	if hasControl(decoded) || strings.Contains(decoded, `\`) {
		return "/"
	}
	parts, ok := pyURLSplit(value)
	if !ok {
		return "/"
	}
	if parts.scheme != "" || parts.netloc != "" {
		expected := identity.CanonicalHTTPSOrigin(baseURL)
		origin := identity.CanonicalHTTPSOrigin(parts.scheme + "://" + parts.netloc)
		if expected == "" || origin != expected || strings.HasPrefix(value, "//") {
			return "/"
		}
	} else if !strings.HasPrefix(value, "/") || strings.HasPrefix(value, "//") {
		return "/"
	}
	path := parts.path
	if path == "" {
		path = "/"
	}
	dp := pyUnquote(pyUnquote(path))
	if strings.HasPrefix(dp, "//") || strings.Contains(dp, `\`) {
		return "/"
	}
	for _, seg := range strings.Split(dp, "/") {
		if seg == "." || seg == ".." {
			return "/"
		}
	}
	switch {
	case strings.HasPrefix(dp, "/lang/"):
		return "/"
	case strings.HasPrefix(dp, "/portal/oauth/"):
		return "/portal/profile"
	case strings.HasPrefix(dp, "/portal/recovery/"), strings.HasPrefix(dp, "/reset/"), strings.HasPrefix(dp, "/invite/"):
		return "/portal/forgot"
	case strings.HasPrefix(dp, "/help/admin-password/reset"), strings.HasPrefix(dp, "/help/admin-password/verify"):
		return "/help/admin-password"
	}
	for _, k := range pyParseQSLKeys(parts.query) {
		low := strings.ToLower(k)
		for _, w := range []string{"code", "token", "secret", "password", "state", "ticket", "credential", "assertion"} {
			if strings.Contains(low, w) {
				return path
			}
		}
	}
	if parts.query != "" {
		return path + "?" + parts.query
	}
	return path
}
