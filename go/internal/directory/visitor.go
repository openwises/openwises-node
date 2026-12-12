package directory

import (
	"errors"
	"math"
	"net"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
)

// Visitor probe policy (Python visitor_probe_policy.py): fixed,
// explicit browser-probe eligibility; no DNS or network requests here.

var probeHostRe = regexp.MustCompile(`^(n[a-z]{2}|ows)[0-9a-f]{32}\.openwises\.com$`)

// ApprovedProbeHosts ports approved_hosts: the explicit allowlist from
// OPENWISES_VISITOR_PROBE_HOSTS (the pre-rename env name read below
// is read for one release when the new one is unset), fail-closed on any
// malformed entry.
func ApprovedProbeHosts() map[string]bool {
	raw, ok := os.LookupEnv("OPENWISES_VISITOR_PROBE_HOSTS")
	if !ok {
		raw = os.Getenv("WISESPI_VISITOR_PROBE_HOSTS")
	}
	if raw == "" || len(raw) > 2048 {
		return map[string]bool{}
	}
	parts := strings.Split(raw, ",")
	if len(parts) > 8 {
		return map[string]bool{}
	}
	out := map[string]bool{}
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if !probeHostRe.MatchString(p) {
			return map[string]bool{}
		}
		out[p] = true
	}
	return out
}

// VisitorProbeURL ports visitor_probe_url.
func VisitorProbeURL(domain string) (string, bool) {
	if ApprovedProbeHosts()[domain] {
		return "https://" + domain + ProbePath, true
	}
	return "", false
}

// probeURLFor is the seam regional_directory._probe_url resolves
// through; tests may substitute it like Python's _probe_fn.
var probeURLFor = func(domain string) (string, bool) {
	return VisitorProbeURL(domain)
}

// LatencySlot ports latency_slot: an unmeasured visitor latency is an
// empty slot inside a hidden 「访客延迟」 fact (Kris 11-22: never "n/a"
// on the list), with a probe URL only for approved hosts. The browser
// probe in /network/latency.js fills in the measured milliseconds and
// shows the fact once a node's health endpoint answers.
func LatencySlot(domain string) string {
	probe := ""
	if u, ok := probeURLFor(domain); ok {
		probe = ` data-probe-url="` + esc(u) + `"`
	}
	return `<span class="node-latency"` + probe + `></span>`
}

// PublicLister is the directory surface the CSP helper needs.
type PublicLister interface {
	Public() ([]SiteRow, error)
}

// ApplyVisitorProbeCSP ports apply_visitor_probe_csp: it mutates the
// header list in place (returned for convenience), adding only the
// explicit connect-src grant for approved, publicly listed hosts.
func ApplyVisitorProbeCSP(headers [][2]string, dir PublicLister) [][2]string {
	allowed := ApprovedProbeHosts()
	if len(allowed) == 0 {
		return headers
	}
	rows, err := dir.Public()
	if err != nil {
		return headers
	}
	public := map[string]bool{}
	for _, r := range rows {
		public[r.Domain] = true
	}
	var origins []string
	for host := range allowed {
		if public[host] {
			origins = append(origins, "https://"+host)
		}
	}
	sort.Strings(origins)
	if len(origins) == 0 {
		return headers
	}
	for i, h := range headers {
		if !strings.EqualFold(h[0], "content-security-policy") {
			continue
		}
		var parts []string
		for _, p := range strings.Split(h[1], ";") {
			if p = strings.TrimSpace(p); p != "" {
				parts = append(parts, p)
			}
		}
		var positions []int
		for n, part := range parts {
			fields := strings.Fields(part)
			if len(fields) > 0 && strings.ToLower(fields[0]) == "connect-src" {
				positions = append(positions, n)
			}
		}
		if len(positions) > 1 {
			return headers
		}
		if len(positions) == 1 {
			n := positions[0]
			toks := strings.Fields(parts[n])[1:]
			none := false
			for _, t := range toks {
				if t == "'none'" {
					none = true
				}
			}
			if none {
				return headers
			}
			merged := append(append([]string{}, toks...), origins...)
			parts[n] = "connect-src " + strings.Join(dedupStrings(merged), " ")
		} else {
			parts = append(parts, "connect-src 'self' "+strings.Join(origins, " "))
		}
		headers[i] = [2]string{h[0], strings.Join(parts, "; ") + ";"}
	}
	return headers
}

// ApplyVisitorLatencyCSP grants the /network/ page the one
// connect-src the browser latency probe needs: every listed
// instance lives on an openwises.com subdomain, so the grant is
// exactly https://*.openwises.com and nothing else. An explicit
// connect-src overrides the default-src fallback, so 'self' is
// always retained alongside the grant: dropping it (the R1
// regression shipped in go-20261105i and rolled back) blocked
// the page's own same-origin AJAX. A policy that already
// settles connect-src ('none', duplicate directives, or the
// grant itself) is left untouched.
func ApplyVisitorLatencyCSP(headers [][2]string) [][2]string {
	const grant = "https://*.openwises.com"
	for i, h := range headers {
		if !strings.EqualFold(h[0], "content-security-policy") {
			continue
		}
		var parts []string
		for _, p := range strings.Split(h[1], ";") {
			if p = strings.TrimSpace(p); p != "" {
				parts = append(parts, p)
			}
		}
		var positions []int
		for n, part := range parts {
			fields := strings.Fields(part)
			if len(fields) > 0 && strings.ToLower(fields[0]) == "connect-src" {
				positions = append(positions, n)
			}
		}
		if len(positions) > 1 {
			return headers
		}
		if len(positions) == 1 {
			n := positions[0]
			toks := strings.Fields(parts[n])[1:]
			self := false
			for _, t := range toks {
				if t == "'none'" || t == grant {
					return headers
				}
				if t == "'self'" {
					self = true
				}
			}
			merged := append([]string{}, toks...)
			if !self {
				merged = append([]string{"'self'"}, merged...)
			}
			parts[n] = "connect-src " + strings.Join(append(merged, grant), " ")
		} else {
			parts = append(parts, "connect-src 'self' "+grant)
		}
		headers[i] = [2]string{h[0], strings.Join(parts, "; ") + ";"}
	}
	return headers
}

func dedupStrings(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// ProbePlan ports directory_status.ProbePlan.
type ProbePlan struct {
	URL              string
	Addresses        []string
	TimeoutSeconds   float64
	Credentials      string
	Redirects        string
	MaxResponseBytes int
}

var privateOrSpecialNets []*net.IPNet

func init() {
	for _, cidr := range []string{
		// Python ipaddress non-global space (v4): private, shared,
		// loopback, link-local, documentation, benchmarking, reserved.
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
		"169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/29",
		"192.0.0.170/31", "192.0.2.0/24", "192.168.0.0/16",
		"198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24",
		"240.0.0.0/4", "255.255.255.255/32",
		// v6: unspecified, loopback, discard, documentation, ULA,
		// link-local, multicast, and the 2001::/23 special range.
		"::/128", "::1/128", "100::/64", "2001::/23", "2001:db8::/32",
		"fc00::/7", "fe80::/10", "ff00::/8",
	} {
		_, n, err := net.ParseCIDR(cidr)
		if err == nil {
			privateOrSpecialNets = append(privateOrSpecialNets, n)
		}
	}
}

var globalExceptions []*net.IPNet

func init() {
	for _, cidr := range []string{
		// CPython ipaddress exceptions inside 2001::/23: these ranges
		// are neither private nor reserved there.
		"2001:1::1/128", "2001:1::2/128", "2001:3::/32",
		"2001:4:112::/48", "2001:20::/28",
	} {
		_, n, err := net.ParseCIDR(cidr)
		if err == nil {
			globalExceptions = append(globalExceptions, n)
		}
	}
}

func isGlobalIP(ip net.IP) bool {
	for _, n := range globalExceptions {
		if n.Contains(ip) {
			return true
		}
	}
	for _, n := range privateOrSpecialNets {
		if n.Contains(ip) {
			return false
		}
	}
	return true
}

// PlanProbe ports directory_status.probe_plan: a pure, fail-closed
// plan for a future approved visitor transport. No DNS/request here.
func PlanProbe(domain, endpoint string, addresses []string, enabled, memberAllowed bool) (*ProbePlan, error) {
	if !enabled {
		return nil, nil
	}
	if !memberAllowed {
		return nil, errors.New("Member has not allowed a health endpoint.")
	}
	if domain == "" || domain != strings.ToLower(domain) || strings.HasSuffix(domain, ".") {
		return nil, errors.New("Canonical member domain required.")
	}
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "https" || u.Host != domain || u.Path != ProbePath ||
		u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.User != nil {
		return nil, errors.New("Fixed same-member HTTPS health endpoint required.")
	}
	if len(addresses) == 0 || len(addresses) > 16 {
		return nil, errors.New("Public resolution required.")
	}
	seen := map[string]bool{}
	var ips []string
	for _, value := range addresses {
		ip := net.ParseIP(value)
		if ip == nil {
			return nil, errors.New("Invalid address.")
		}
		if strings.Contains(value, ":") && ip.To4() != nil {
			return nil, errors.New("Non-public destination.") // IPv4-mapped
		}
		if !isGlobalIP(ip) || ip.IsMulticast() {
			return nil, errors.New("Non-public destination.")
		}
		canon := ip.String()
		if !seen[canon] {
			seen[canon] = true
			ips = append(ips, canon)
		}
	}
	sort.Strings(ips)
	return &ProbePlan{
		URL: endpoint, Addresses: ips, TimeoutSeconds: 2.0,
		Credentials: "omit", Redirects: "error", MaxResponseBytes: 1024,
	}, nil
}

// ProbeResult mirrors VisitorProbe.run's dict.
type ProbeResult struct {
	State     string
	LatencyMs *int
}

// VisitorProbe ports directory_status.VisitorProbe with an injected
// transport and monotonic clock (seconds).
type VisitorProbe struct {
	Transport   func(plan *ProbePlan) (int, []byte, error)
	Clock       func() float64
	lastAttempt *float64
}

// Run executes the plan through the transport with the 30 second
// self-rate-limit and the strict health-response contract.
func (p *VisitorProbe) Run(plan *ProbePlan) ProbeResult {
	if plan == nil {
		return ProbeResult{State: "disabled"}
	}
	start := p.Clock()
	if p.lastAttempt != nil && start-*p.lastAttempt < 30 {
		return ProbeResult{State: "rate_limited"}
	}
	p.lastAttempt = &start
	code, body, err := p.Transport(plan)
	duration := p.Clock() - start
	if err != nil || math.IsNaN(duration) || math.IsInf(duration, 0) ||
		duration < 0 || duration > plan.TimeoutSeconds ||
		code != 200 || string(body) != `{"status":"ok"}` || len(body) > plan.MaxResponseBytes {
		return ProbeResult{State: "failed"}
	}
	ms := int(math.Round(duration * 1000))
	return ProbeResult{State: "measured", LatencyMs: &ms}
}
