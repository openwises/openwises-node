package upstreamauth

import (
	"net/netip"
	"regexp"
	"strings"

	"golang.org/x/text/unicode/norm"
)

// SafeURL is the source safe_url: the value itself when it is a str of at
// most 8192 code points, without C0 controls, whose CPython 3.13 urlsplit
// succeeds with scheme "https", a non-empty hostname and no userinfo
// username/password; otherwise "".
func SafeURL(value any) string {
	s, ok := value.(string)
	if !ok {
		return ""
	}
	rs := runes(s)
	if len(rs) > 8192 {
		return ""
	}
	for _, r := range rs {
		if r < 32 {
			return ""
		}
	}
	scheme, netloc, ok := urlsplit(rs)
	if !ok || scheme != "https" {
		return ""
	}
	user, pass, hasPass, hasUser := userinfo(netloc)
	if hostname(netloc) == "" || hasUser && user != "" || hasPass && pass != "" {
		return ""
	}
	return s
}

const schemeChars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+-."

// urlsplit returns (scheme, netloc, ok=false on ValueError) for a value that
// is known to contain no C0 controls.
func urlsplit(rs []rune) (string, string, bool) {
	// lstrip C0 controls or space (only space can remain here); tab/CR/LF
	// removal is a no-op for the same reason.
	for len(rs) > 0 && rs[0] <= ' ' {
		rs = rs[1:]
	}
	scheme := ""
	url := rs
	if i := indexRune(url, ':'); i > 0 && url[0] < 0x80 && isASCIIAlpha(url[0]) {
		all := true
		for _, c := range url[:i] {
			if c >= 0x80 || !strings.ContainsRune(schemeChars, c) {
				all = false
				break
			}
		}
		if all {
			scheme = strings.ToLower(string(url[:i]))
			url = url[i+1:]
		}
	}
	netloc := ""
	if len(url) >= 2 && url[0] == '/' && url[1] == '/' {
		end := len(url)
		for k := 2; k < len(url); k++ {
			if url[k] == '/' || url[k] == '?' || url[k] == '#' {
				end = k
				break
			}
		}
		netloc = fromRunes(url[2:end])
		open, close := strings.Contains(netloc, "["), strings.Contains(netloc, "]")
		if open != close {
			return "", "", false
		}
		if open && close && !checkBracketedNetloc(netloc) {
			return "", "", false
		}
	}
	if !checkNetloc(netloc) {
		return "", "", false
	}
	return scheme, netloc, true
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

func rpartition(s, sep string) (string, string, bool) {
	i := strings.LastIndex(s, sep)
	if i < 0 {
		return "", s, false
	}
	return s[:i], s[i+len(sep):], true
}

func partition(s, sep string) (string, string, bool) {
	a, b, ok := strings.Cut(s, sep)
	if !ok {
		return s, "", false
	}
	return a, b, true
}

var ipvFuture = regexp.MustCompile(`\Av[a-fA-F0-9]+\.(?s:.)+\z`)

func checkBracketedNetloc(netloc string) bool {
	_, hp, _ := rpartition(netloc, "@")
	before, bracketed, open := partition(hp, "[")
	var host string
	if open {
		if before != "" {
			return false
		}
		var port string
		host, port, _ = partition(bracketed, "]")
		if port != "" && !strings.HasPrefix(port, ":") {
			return false
		}
	} else {
		host, _, _ = partition(hp, ":")
	}
	if strings.HasPrefix(host, "v") {
		// Python `.` in this pattern does not match "\n"; no C0 remains here.
		return ipvFuture.MatchString(host)
	}
	return pyIPAddressIsV6(host)
}

// pyIPAddressIsV6 is ipaddress.ip_address(host) succeeding with an IPv6
// address (an IPv4 address in brackets is a ValueError).
func pyIPAddressIsV6(host string) bool {
	addr, scope, hasScope := partition(host, "%")
	if hasScope && (scope == "" || strings.Contains(scope, "%")) {
		return false
	}
	if !isASCII(addr) || strings.ContainsAny(addr, " ") {
		return false
	}
	a, err := netip.ParseAddr(addr)
	if err != nil {
		return false
	}
	return a.Is6()
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

func checkNetloc(netloc string) bool {
	if netloc == "" || isASCII(netloc) {
		return true
	}
	n := strings.NewReplacer("@", "", ":", "", "#", "", "?", "").Replace(netloc)
	n2 := norm.NFKC.String(n)
	if n == n2 {
		return true
	}
	return !strings.ContainsAny(n2, "/?#@:")
}

// userinfo mirrors SplitResult.username/password.
func userinfo(netloc string) (user, pass string, hasPass, hasUser bool) {
	info, _, have := rpartition(netloc, "@")
	if !have {
		return "", "", false, false
	}
	user, pass, hasPass = partition(info, ":")
	return user, pass, hasPass, true
}

// hostname mirrors SplitResult.hostname truthiness ("" for None).
func hostname(netloc string) string {
	_, hostinfo, _ := rpartition(netloc, "@")
	_, bracketed, open := partition(hostinfo, "[")
	var host string
	if open {
		host, _, _ = partition(bracketed, "]")
	} else {
		host, _, _ = partition(hostinfo, ":")
	}
	return host
}
