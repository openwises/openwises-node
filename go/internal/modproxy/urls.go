package modproxy

// Request-target semantics of the source stack: uvicorn's scope path
// (urllib unquote with UTF-8 'replace'), Starlette's request.url
// (?, #, \ escaped; \t\r\n removed by urlsplit; query split at '#'),
// httpx URL quoting/normalization of the forwarded URL, and
// urllib.parse.urlparse(...).netloc for the WebSocket Origin check.

import (
	"errors"
	"strings"
	"unicode/utf8"
)

var errInvalidURL = errors.New("modproxy: invalid URL")

func unhex(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

// unquoteToBytes is urllib.parse.unquote_to_bytes: valid %XX decoded,
// anything else literal.
func unquoteToBytes(s string) []byte {
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			h, ok1 := unhex(s[i+1])
			l, ok2 := unhex(s[i+2])
			if ok1 && ok2 {
				out = append(out, h<<4|l)
				i += 2
				continue
			}
		}
		out = append(out, s[i])
	}
	return out
}

// pyUTF8Replace is bytes.decode("utf-8", "replace") (CPython: one U+FFFD
// per maximal invalid subpart).
func pyUTF8Replace(b []byte) string {
	var sb strings.Builder
	for i := 0; i < len(b); {
		c := b[i]
		if c < 0x80 {
			sb.WriteByte(c)
			i++
			continue
		}
		var need int
		lo, hi := byte(0x80), byte(0xBF)
		switch {
		case c >= 0xC2 && c <= 0xDF:
			need = 1
		case c == 0xE0:
			need, lo = 2, 0xA0
		case c >= 0xE1 && c <= 0xEC, c == 0xEE, c == 0xEF:
			need = 2
		case c == 0xED:
			need, hi = 2, 0x9F
		case c == 0xF0:
			need, lo = 3, 0x90
		case c >= 0xF1 && c <= 0xF3:
			need = 3
		case c == 0xF4:
			need, hi = 3, 0x8F
		default:
			sb.WriteRune(utf8.RuneError)
			i++
			continue
		}
		j := i + 1
		ok := true
		for k := 0; k < need; k++ {
			if j >= len(b) {
				ok = false
				break
			}
			l, h := byte(0x80), byte(0xBF)
			if k == 0 {
				l, h = lo, hi
			}
			if b[j] < l || b[j] > h {
				ok = false
				break
			}
			j++
		}
		if !ok {
			sb.WriteRune(utf8.RuneError)
			i = j
			continue
		}
		sb.Write(b[i:j])
		i = j
	}
	return sb.String()
}

// ScopePath is uvicorn's scope["path"] for a raw request path.
func ScopePath(raw string) string {
	if !strings.Contains(raw, "%") {
		return raw
	}
	return pyUTF8Replace(unquoteToBytes(raw))
}

func removeTabs(s string) string {
	if !strings.ContainsAny(s, "\t\r\n") {
		return s
	}
	return strings.NewReplacer("\t", "", "\r", "", "\n", "").Replace(s)
}

// StarlettePath is request.url.path for a scope path.
func StarlettePath(scope string) string {
	p := strings.NewReplacer("?", "%3F", "#", "%23", "\\", "%5C").Replace(scope)
	return removeTabs(p)
}

// StarletteQuery is request.url.query for a raw query string: strict
// UTF-8 decode (an error is a 500 in the source), then the urlsplit
// fragment cut and \t\r\n removal.
func StarletteQuery(raw string) (string, error) {
	if !utf8.ValidString(raw) {
		return "", errInvalidURL
	}
	q := removeTabs(raw)
	if i := strings.IndexByte(q, '#'); i >= 0 {
		q = q[:i]
	}
	return q, nil
}

// normalizePath is httpx normalize_path (RFC 3986 5.2.4).
func normalizePath(path string) string {
	if !strings.Contains(path, ".") {
		return path
	}
	comps := strings.Split(path, "/")
	has := false
	for _, c := range comps {
		if c == "." || c == ".." {
			has = true
			break
		}
	}
	if !has {
		return path
	}
	var out []string
	for _, c := range comps {
		switch c {
		case ".":
		case "..":
			if len(out) > 0 && !(len(out) == 1 && out[0] == "") {
				out = out[:len(out)-1]
			}
		default:
			out = append(out, c)
		}
	}
	return strings.Join(out, "/")
}

func isUnreserved(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '.' || c == '_' || c == '~'
}

// httpxQuote is httpx quote(): keep valid %XX, escape everything outside
// unreserved+safe (UTF-8 bytes, uppercase hex).
func httpxQuote(s string, unsafe string) string {
	var sb strings.Builder
	const hx = "0123456789ABCDEF"
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '%' && i+2 < len(s) {
			if _, ok := unhex(s[i+1]); ok {
				if _, ok := unhex(s[i+2]); ok {
					sb.WriteString(s[i : i+3])
					i += 2
					continue
				}
			}
		}
		if c >= 0x80 || strings.IndexByte(unsafe, c) >= 0 {
			sb.WriteByte('%')
			sb.WriteByte(hx[c>>4])
			sb.WriteByte(hx[c&15])
			continue
		}
		sb.WriteByte(c)
	}
	return sb.String()
}

func hasNonPrintableASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7F {
			return true
		}
	}
	return false
}

// HTTPXTarget is the request target httpx sends for base+path(+?query):
// non-printable ASCII is an InvalidURL; dot segments are removed; the path
// and query are quoted with the WHATWG path/query percent-encode sets.
func HTTPXTarget(path, query string) (string, error) {
	if hasNonPrintableASCII(path) || hasNonPrintableASCII(query) {
		return "", errInvalidURL
	}
	if strings.HasPrefix(path, ":") {
		return "", errInvalidURL
	}
	np := normalizePath(path)
	if np == "" {
		np = "/" // an absolute URL with an authority has at least "/"
	}
	t := httpxQuote(np, " \"#<>?`{}")
	if query != "" {
		t += "?" + httpxQuote(query, " \"#<>")
	}
	return t, nil
}

// ModelPath is modproxy._model_path's normalized path (after the raw
// '%'/'\' refusal): httpx path of the Starlette path, trailing '/' removed.
func ModelPath(stPath string) string {
	p := normalizePath(httpxQuote(stPath, " \"#<>?`{}"))
	return strings.TrimRight(pyUTF8Replace(unquoteToBytes(p)), "/")
}

// QueryKeys is the key list of Starlette QueryParams(query_string)
// (parse_qsl(qs.decode("latin-1"), keep_blank_values=True)).
func QueryKeys(raw string) []string {
	var keys []string
	for _, part := range strings.Split(string(latin1(raw)), "&") {
		if part == "" {
			continue
		}
		name, _, _ := strings.Cut(part, "=")
		name = strings.ReplaceAll(name, "+", " ")
		keys = append(keys, unquoteStr(name))
	}
	return keys
}

// unquoteStr is urllib.parse.unquote(str) (UTF-8, errors='replace'),
// applied to each ASCII run of a str.
func unquoteStr(s string) string {
	if !strings.Contains(s, "%") {
		return s
	}
	var sb strings.Builder
	start := 0
	flush := func(end int) {
		if end > start {
			sb.WriteString(pyUTF8Replace(unquoteToBytes(s[start:end])))
		}
	}
	for i, r := range s {
		if r >= 0x80 {
			flush(i)
			sb.WriteRune(r)
			start = i + utf8.RuneLen(r)
		}
	}
	flush(len(s))
	return sb.String()
}

var schemeChars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+-."

// URLNetloc is urllib.parse.urlparse(url).netloc for a latin-1 decoded
// header value (as code points); ok=false where urlsplit raises.
func URLNetloc(rs []rune) (string, bool) {
	// lstrip WHATWG C0 control or space, then drop \t\r\n everywhere.
	i := 0
	for i < len(rs) && rs[i] <= 0x20 {
		i++
	}
	var u []rune
	for _, r := range rs[i:] {
		if r != '\t' && r != '\r' && r != '\n' {
			u = append(u, r)
		}
	}
	if c := indexRune(u, ':'); c > 0 && isASCIIAlpha(u[0]) {
		ok := true
		for _, r := range u[:c] {
			if r > 0x7F || !strings.ContainsRune(schemeChars, r) {
				ok = false
				break
			}
		}
		if ok {
			u = u[c+1:]
		}
	}
	if len(u) < 2 || u[0] != '/' || u[1] != '/' {
		return "", true
	}
	end := len(u)
	for k := 2; k < len(u); k++ {
		if u[k] == '/' || u[k] == '?' || u[k] == '#' {
			end = k
			break
		}
	}
	netloc := u[2:end]
	lb, rb := indexRune(netloc, '[') >= 0, indexRune(netloc, ']') >= 0
	if lb != rb {
		return "", false
	}
	ascii := true
	for _, r := range netloc {
		if r > 0x7F {
			ascii = false
			break
		}
	}
	if !ascii {
		var n []rune
		for _, r := range netloc {
			if r != '@' && r != ':' && r != '#' && r != '?' {
				n = append(n, r)
			}
		}
		n2 := nfkc(n)
		if !equalRunes(n, n2) && strings.ContainsAny(string(n2), "/?#@:") {
			return "", false
		}
	}
	return string(netloc), true
}

func indexRune(rs []rune, c rune) int {
	for i, r := range rs {
		if r == c {
			return i
		}
	}
	return -1
}

func isASCIIAlpha(r rune) bool { return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' }
