// Package gatewaybaseurl (Q41.i) is the pure normalization and address policy
// of 83c codex_config.gateway_base_url for the server-owned gateway setting.
// It performs no DNS, network or configuration access; a normalized URL is a
// policy result, not proof that the gateway is owned, reachable or trusted.
package gatewaybaseurl

import (
	"errors"
	"strconv"
	"strings"
)

// Source CodexConfigError messages (never echo the input).
var (
	ErrInvalidURL       = errors.New("Invalid server gateway URL")
	ErrInvalidHost      = errors.New("Invalid server gateway host")
	ErrHTTPSRequired    = errors.New("The server gateway requires HTTPS")
	ErrLoopbackTestOnly = errors.New("Loopback gateway is test-only")
	ErrNonpublic        = errors.New("Nonpublic gateway is not allowed")
)

const maxURLLength = 2048

func isAlpha(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }
func isDigit(c byte) bool { return c >= '0' && c <= '9' }
func isHex(c byte) bool   { return isDigit(c) || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F' }

func isSchemeChar(c byte) bool { return isAlpha(c) || isDigit(c) || c == '+' || c == '-' || c == '.' }

// partition is Python str.partition.
func partition(s string, sep byte) (before, after string, found bool) {
	if i := strings.IndexByte(s, sep); i >= 0 {
		return s[:i], s[i+1:], true
	}
	return s, "", false
}

// ip is a parsed address; IPv4 is stored in b[12:16] with v4 set.
type ip struct {
	v4 bool
	b  [16]byte
}

func (a ip) v4val() uint32 {
	return uint32(a.b[12])<<24 | uint32(a.b[13])<<16 | uint32(a.b[14])<<8 | uint32(a.b[15])
}

// mapped reports ::ffff:0:0/96 (Python IPv6Address.ipv4_mapped is not None).
func (a ip) mapped() bool {
	if a.v4 {
		return false
	}
	for i := 0; i < 10; i++ {
		if a.b[i] != 0 {
			return false
		}
	}
	return a.b[10] == 0xff && a.b[11] == 0xff
}

// parseIPv4 is ipaddress IPv4 strict parsing (Python 3.13.5).
func parseIPv4(s string) (uint32, bool) {
	octets := strings.Split(s, ".")
	if s == "" || len(octets) != 4 {
		return 0, false
	}
	var v uint32
	for _, o := range octets {
		if o == "" || len(o) > 3 {
			return 0, false
		}
		for i := 0; i < len(o); i++ {
			if !isDigit(o[i]) {
				return 0, false
			}
		}
		if o != "0" && o[0] == '0' {
			return 0, false
		}
		n, _ := strconv.Atoi(o)
		if n > 255 {
			return 0, false
		}
		v = v<<8 | uint32(n)
	}
	return v, true
}

func parseHextet(s string) (uint16, bool) {
	if s == "" || len(s) > 4 {
		return 0, false
	}
	var v uint16
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !isHex(c) {
			return 0, false
		}
		var d byte
		switch {
		case isDigit(c):
			d = c - '0'
		case c >= 'a':
			d = c - 'a' + 10
		default:
			d = c - 'A' + 10
		}
		v = v<<4 | uint16(d)
	}
	return v, true
}

// parseIPv6 is ipaddress._BaseV6._ip_int_from_string (Python 3.13.5) without
// scope ids ('%' never reaches a successful normalization in the source).
func parseIPv6(s string) ([16]byte, bool) {
	var out [16]byte
	if s == "" || len(s) > 45 || strings.ContainsAny(s, "%/") {
		return out, false
	}
	parts := strings.SplitN(s, ":", 10)
	if len(parts) < 3 {
		return out, false
	}
	if last := parts[len(parts)-1]; strings.Contains(last, ".") {
		v, ok := parseIPv4(last)
		if !ok {
			return out, false
		}
		parts = append(parts[:len(parts)-1], strconv.FormatUint(uint64(v>>16), 16), strconv.FormatUint(uint64(v&0xffff), 16))
	}
	if len(parts) > 9 {
		return out, false
	}
	skip := -1
	for i := 1; i < len(parts)-1; i++ {
		if parts[i] == "" {
			if skip >= 0 {
				return out, false
			}
			skip = i
		}
	}
	var hi, lo int
	if skip >= 0 {
		hi, lo = skip, len(parts)-skip-1
		if parts[0] == "" {
			if hi--; hi != 0 {
				return out, false
			}
		}
		if parts[len(parts)-1] == "" {
			if lo--; lo != 0 {
				return out, false
			}
		}
		if 8-(hi+lo) < 1 {
			return out, false
		}
	} else {
		if len(parts) != 8 || parts[0] == "" || parts[7] == "" {
			return out, false
		}
		hi, lo = 8, 0
	}
	var h [8]uint16
	for i := 0; i < hi; i++ {
		v, ok := parseHextet(parts[i])
		if !ok {
			return out, false
		}
		h[i] = v
	}
	for i := 0; i < lo; i++ {
		v, ok := parseHextet(parts[len(parts)-lo+i])
		if !ok {
			return out, false
		}
		h[8-lo+i] = v
	}
	for i, v := range h {
		out[2*i], out[2*i+1] = byte(v>>8), byte(v)
	}
	return out, true
}

// parseIP is ipaddress.ip_address: IPv4 first, then IPv6.
func parseIP(s string) (ip, bool) {
	if v, ok := parseIPv4(s); ok {
		a := ip{v4: true}
		a.b[12], a.b[13], a.b[14], a.b[15] = byte(v>>24), byte(v>>16), byte(v>>8), byte(v)
		return a, true
	}
	if b, ok := parseIPv6(s); ok {
		return ip{b: b}, true
	}
	return ip{}, false
}

type net4 struct {
	addr uint32
	bits uint
}

func (n net4) contains(v uint32) bool {
	if n.bits == 0 {
		return true
	}
	return v>>(32-n.bits) == n.addr>>(32-n.bits)
}

type net6 struct {
	addr [16]byte
	bits uint
}

func (n net6) contains(b [16]byte) bool {
	full, rem := n.bits/8, n.bits%8
	for i := uint(0); i < full; i++ {
		if b[i] != n.addr[i] {
			return false
		}
	}
	if rem == 0 {
		return true
	}
	mask := byte(0xff << (8 - rem))
	return b[full]&mask == n.addr[full]&mask
}

func mustNet4(s string) net4 {
	a, bits, _ := strings.Cut(s, "/")
	v, ok := parseIPv4(a)
	n, err := strconv.Atoi(bits)
	if !ok || err != nil {
		panic("bad net4 " + s)
	}
	return net4{v, uint(n)}
}

func mustNet6(s string) net6 {
	a, bits, _ := strings.Cut(s, "/")
	b, ok := parseIPv6(a)
	n, err := strconv.Atoi(bits)
	if !ok || err != nil {
		panic("bad net6 " + s)
	}
	return net6{b, uint(n)}
}

// Explicit Python 3.13.5 ipaddress tables (not Go IsGlobalUnicast); pinned
// against the fixture by the tests.
var (
	ipv4Private = []string{"0.0.0.0/8", "10.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
		"192.0.0.0/24", "192.0.0.170/31", "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24",
		"203.0.113.0/24", "240.0.0.0/4", "255.255.255.255/32"}
	ipv4PrivateExceptions = []string{"192.0.0.9/32", "192.0.0.10/32"}
	ipv4PublicExclusion   = "100.64.0.0/10"
	ipv4Loopback          = "127.0.0.0/8"
	ipv6Private           = []string{"::1/128", "::/128", "::ffff:0.0.0.0/96", "64:ff9b:1::/48", "100::/64",
		"2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20", "fc00::/7", "fe80::/10"}
	ipv6PrivateExceptions = []string{"2001:1::1/128", "2001:1::2/128", "2001:3::/32", "2001:4:112::/48",
		"2001:20::/28", "2001:30::/28"}
)

var (
	v4priv, v4exc []net4
	v6priv, v6exc []net6
	v4pub, v4loop net4
)

func init() {
	for _, s := range ipv4Private {
		v4priv = append(v4priv, mustNet4(s))
	}
	for _, s := range ipv4PrivateExceptions {
		v4exc = append(v4exc, mustNet4(s))
	}
	for _, s := range ipv6Private {
		v6priv = append(v6priv, mustNet6(s))
	}
	for _, s := range ipv6PrivateExceptions {
		v6exc = append(v6exc, mustNet6(s))
	}
	v4pub, v4loop = mustNet4(ipv4PublicExclusion), mustNet4(ipv4Loopback)
}

func private4(v uint32) bool {
	in := false
	for _, n := range v4priv {
		if n.contains(v) {
			in = true
		}
	}
	for _, n := range v4exc {
		if n.contains(v) {
			return false
		}
	}
	return in
}

func (a ip) isLoopback() bool {
	if a.v4 || a.mapped() {
		return v4loop.contains(a.v4val())
	}
	return a.b == [16]byte{15: 1}
}

func (a ip) isGlobal() bool {
	if a.v4 || a.mapped() {
		v := a.v4val()
		return !v4pub.contains(v) && !private4(v)
	}
	in := false
	for _, n := range v6priv {
		if n.contains(a.b) {
			in = true
		}
	}
	for _, n := range v6exc {
		if n.contains(a.b) {
			in = false
		}
	}
	return !in
}

func dotted(v uint32) string {
	return strconv.Itoa(int(v>>24)) + "." + strconv.Itoa(int(v>>16&0xff)) + "." + strconv.Itoa(int(v>>8&0xff)) + "." + strconv.Itoa(int(v&0xff))
}

// compressed is Python's address.compressed.
func (a ip) compressed() string {
	if a.v4 {
		return dotted(a.v4val())
	}
	if a.mapped() {
		return "::ffff:" + dotted(a.v4val())
	}
	var h [8]string
	var z [8]bool
	for i := 0; i < 8; i++ {
		v := uint16(a.b[2*i])<<8 | uint16(a.b[2*i+1])
		h[i], z[i] = strconv.FormatUint(uint64(v), 16), v == 0
	}
	bestStart, bestLen, curStart, curLen := -1, 0, -1, 0
	for i := 0; i < 8; i++ {
		if z[i] {
			if curStart < 0 {
				curStart = i
			}
			curLen++
			if curLen > bestLen {
				bestStart, bestLen = curStart, curLen
			}
		} else {
			curStart, curLen = -1, 0
		}
	}
	if bestLen > 1 {
		return strings.Join(h[:bestStart], ":") + "::" + strings.Join(h[bestStart+bestLen:], ":")
	}
	return strings.Join(h[:], ":")
}

// ipvFuture is \Av[a-fA-F0-9]+\..+\Z (urllib.parse._check_bracketed_host).
func ipvFuture(s string) bool {
	if len(s) < 4 || s[0] != 'v' {
		return false
	}
	i := 1
	for i < len(s) && isHex(s[i]) {
		i++
	}
	return i > 1 && i < len(s) && s[i] == '.' && i+1 < len(s)
}

// checkBracketedNetloc is urllib.parse._check_bracketed_netloc (3.13.5).
func checkBracketedNetloc(netloc string) bool {
	hp := netloc[strings.LastIndexByte(netloc, '@')+1:]
	var hostname string
	if before, bracketed, ok := partition(hp, '['); ok {
		if before != "" {
			return false
		}
		h, port, _ := partition(bracketed, ']')
		if port != "" && port[0] != ':' {
			return false
		}
		hostname = h
	} else {
		hostname, _, _ = partition(hp, ':')
	}
	if strings.HasPrefix(hostname, "v") {
		return ipvFuture(hostname)
	}
	if _, ok := parseIPv4(hostname); ok {
		return false
	}
	_, ok := parseIPv6(hostname)
	return ok
}

// hostinfo is SplitResult._hostinfo.
func hostinfo(netloc string) (hostname, port string) {
	hi := netloc[strings.LastIndexByte(netloc, '@')+1:]
	if _, bracketed, ok := partition(hi, '['); ok {
		h, after, _ := partition(bracketed, ']')
		_, p, _ := partition(after, ':')
		return h, p
	}
	h, p, _ := partition(hi, ':')
	return h, p
}

var labelOK = func(l string) bool {
	if len(l) < 1 || len(l) > 63 {
		return false
	}
	an := func(c byte) bool { return c >= 'a' && c <= 'z' || isDigit(c) }
	if !an(l[0]) || !an(l[len(l)-1]) {
		return false
	}
	for i := 1; i < len(l)-1; i++ {
		if !an(l[i]) && l[i] != '-' {
			return false
		}
	}
	return true
}

// validName is the source IDNA ASCII fast path plus the label/length rules.
func validName(host string) bool {
	labels := strings.Split(host, ".")
	for _, l := range labels[:len(labels)-1] {
		if len(l) == 0 || len(l) >= 64 {
			return false
		}
	}
	if len(labels[len(labels)-1]) >= 64 {
		return false
	}
	if host != "localhost" && len(labels) < 2 || len(host) > 253 ||
		strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".local") {
		return false
	}
	for _, l := range labels {
		if !labelOK(l) {
			return false
		}
	}
	return true
}

// Normalize is gateway_base_url(serverURL, test_context=testContext).
func Normalize(serverURL string, testContext bool) (string, error) {
	if serverURL == "" || len(serverURL) > maxURLLength {
		return "", ErrInvalidURL
	}
	for i := 0; i < len(serverURL); i++ {
		// D1: any non-ASCII byte is refused (no IDNA 2003 / NFKC port).
		if c := serverURL[i]; c >= 0x80 || c <= 32 || c == 127 || c == '\\' {
			return "", ErrInvalidURL
		}
	}
	// urllib.parse.urlsplit (3.13.5)
	scheme, rest := "", serverURL
	if i := strings.IndexByte(serverURL, ':'); i > 0 && isAlpha(serverURL[0]) {
		ok := true
		for j := 0; j < i; j++ {
			if !isSchemeChar(serverURL[j]) {
				ok = false
				break
			}
		}
		if ok {
			scheme, rest = strings.ToLower(serverURL[:i]), serverURL[i+1:]
		}
	}
	netloc, path := "", rest
	if strings.HasPrefix(rest, "//") {
		end := len(rest)
		if k := strings.IndexAny(rest[2:], "/?#"); k >= 0 {
			end = k + 2
		}
		netloc, path = rest[2:end], rest[end:]
		open, closeB := strings.Contains(netloc, "["), strings.Contains(netloc, "]")
		if open != closeB || open && !checkBracketedNetloc(netloc) {
			return "", ErrInvalidURL
		}
	}
	hostname, portStr := hostinfo(netloc)
	port := -1
	if portStr != "" {
		n := 0
		for i := 0; i < len(portStr); i++ {
			if !isDigit(portStr[i]) {
				return "", ErrInvalidURL
			}
			if n <= 65535 {
				n = n*10 + int(portStr[i]-'0')
			}
		}
		if n > 65535 {
			return "", ErrInvalidURL
		}
		port = n
	}
	host := strings.ToLower(hostname)
	if host == "" || strings.Contains(netloc, "@") || strings.ContainsAny(serverURL, "?#") ||
		strings.Contains(host, "%") || strings.HasSuffix(netloc, ":") ||
		!(path == "" || path == "/" || path == "/v1" || path == "/v1/") {
		return "", ErrInvalidURL
	}
	addr, isIP := parseIP(host)
	if !isIP && strings.Trim(host, "0123456789.") == "" {
		return "", ErrInvalidHost
	}
	loopback := host == "localhost" || isIP && addr.isLoopback()
	if scheme != "https" && !(testContext && scheme == "http" && loopback) {
		return "", ErrHTTPSRequired
	}
	if loopback && !testContext {
		return "", ErrLoopbackTestOnly
	}
	var normalized string
	if isIP {
		if !addr.isGlobal() && !(testContext && addr.isLoopback()) {
			return "", ErrNonpublic
		}
		normalized = addr.compressed()
		if !addr.v4 {
			normalized = "[" + normalized + "]"
		}
	} else {
		if !validName(host) {
			return "", ErrInvalidHost
		}
		normalized = host
	}
	if port == 0 {
		return "", ErrInvalidURL
	}
	defaultPort := 80
	if scheme == "https" {
		defaultPort = 443
	}
	if port >= 0 && port != defaultPort {
		normalized += ":" + strconv.Itoa(port)
	}
	return scheme + "://" + normalized + "/v1", nil
}
