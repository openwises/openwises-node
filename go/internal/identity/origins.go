// origins.go is a behavior-equivalent Go port of
// platform/app/openwises_identity/origins.py (21 lines): the shared strict
// HTTPS-origin parser. No runtime settings or network.
package identity

import (
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

var originHostPattern = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$`)

// CanonicalHTTPSOrigin returns the canonical form of an HTTPS origin, or
// "" for anything that is not exactly one: scheme https, a hostname (DNS
// name per the strict pattern, or a bracketed IPv6 literal), no userinfo,
// no path beyond "/", no query or fragment, and no port other than an
// explicit non-default one.
func CanonicalHTTPSOrigin(value string) string {
	u, err := url.Parse(value)
	if err != nil {
		return ""
	}
	if !strings.EqualFold(u.Scheme, "https") || u.Host == "" {
		return ""
	}
	if u.User != nil {
		password, hasPassword := u.User.Password()
		if u.User.Username() != "" || (hasPassword && password != "") {
			return ""
		}
	}
	if (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return ""
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return ""
	}
	port := 0
	if portText := u.Port(); portText != "" {
		n, err := strconv.Atoi(portText)
		if err != nil || n < 0 || n > 65535 {
			return ""
		}
		port = n
	}
	if strings.Contains(host, ":") {
		// A colon in the hostname means a bracketed IP literal; Python
		// accepts any parseable IPv6 address here, including
		// IPv4-mapped forms like ::ffff:1.2.3.4.
		if net.ParseIP(host) == nil {
			return ""
		}
		host = "[" + host + "]"
	} else if !originHostPattern.MatchString(host) {
		return ""
	}
	if port != 0 && port != 443 {
		return "https://" + host + ":" + strconv.Itoa(port)
	}
	return "https://" + host
}
