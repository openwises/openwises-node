package connectivity

// latency.go — node latency probes (node 1.0.21, docs/node-latency-probe-spec.md).
// With cap latency_probe the centre's node-config reply lists probe points
//
//	"latency_probes":[{"id":"c-de-1","host":"openwises.com","port":443},…]
//
// and, only after a reply accepted the cap, the agent reports
//
//	"latency":[{"probe":"c-de-1","median_ms":38,"samples":5},…]
//
// (TLS handshake time to our own boxes, certificate verified against the
// probe host; never an address, never via a relay). 1.0.21 first timed the
// bare TCP connect, which a transparent proxy or TUN egress (common for
// nodes in China, and the build host's own) answers locally in 0-1 ms; a proxy cannot
// complete our TLS handshake with our certificate, so the handshake time
// is the server-side round trip. A MITM proxy fails verification: no sample.

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"os"
	"regexp"
	"sort"
	"strconv"
	"time"
)

// CapLatencyProbe is the node-config cap of an agent that measures probes.
const CapLatencyProbe = "latency_probe"

// LatencyMaxEntries bounds the probe list and the report (the centre's limit).
const LatencyMaxEntries = 16

// LatencyProbe is one probe point from the centre.
type LatencyProbe struct {
	ID   string
	Host string
	Port int
}

// LatencyResult is one measured probe point. Proxied (sent as
// "proxied":true, never as false): the probe host resolved to a fake-ip or
// non-public address, or the agent runs with a proxy set: the round trip
// includes a proxy's upstream hop, so the centre keeps it as admin info and
// never uses it for location hints.
type LatencyResult struct {
	Probe    string
	MedianMS int64
	Samples  int64
	Proxied  bool
}

var proxiedNets = func() []*net.IPNet {
	out := []*net.IPNet{}
	for _, c := range []string{"198.18.0.0/15", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10",
		"127.0.0.0/8", "::1/128", "fc00::/7", "fe80::/10", "169.254.0.0/16"} {
		_, n, _ := net.ParseCIDR(c)
		out = append(out, n)
	}
	return out
}()

// ProxiedAddress reports an address in a fake-ip or non-public range.
func ProxiedAddress(ip string) bool {
	p := net.ParseIP(ip)
	if p == nil {
		return true
	}
	for _, n := range proxiedNets {
		if n.Contains(p) {
			return true
		}
	}
	return false
}

// ProxyEnv reports a proxy configured in the agent's environment (a system
// proxy the node computer routes through).
var ProxyEnv = func() bool {
	for _, k := range []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"} {
		if os.Getenv(k) != "" {
			return true
		}
	}
	return false
}

var (
	latencyIDRe   = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,39}$`)
	latencyHostRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$`)
)

// takeLatencyProbes removes the reply's "latency_probes" (only parsed when
// the request sent the cap; ok false = malformed).
func takeLatencyProbes(body *Record, sent bool) (list []LatencyProbe, present, ok bool) {
	v, has := body.Get("latency_probes")
	if !has {
		return nil, false, true
	}
	body.Pop("latency_probes")
	if !sent {
		return nil, false, true
	}
	items, isList := v.([]any)
	if !isList || len(items) > LatencyMaxEntries {
		return nil, true, false
	}
	seen := map[string]bool{}
	list = []LatencyProbe{}
	for _, it := range items {
		rec, isRec := it.(*Record)
		if !isRec || !keysExactly(rec, []string{"host", "id", "port"}) {
			return nil, true, false
		}
		id, _ := rec.Str("id")
		host, _ := rec.Str("host")
		port, okPort := rec.Int("port")
		if !latencyIDRe.MatchString(id) || seen[id] || !latencyHostRe.MatchString(host) || !okPort || port < 1 || port > 65535 {
			return nil, true, false
		}
		seen[id] = true
		list = append(list, LatencyProbe{ID: id, Host: host, Port: int(port)})
	}
	return list, true, true
}

// ValidLatency reports whether a report may be sent.
func ValidLatency(list []LatencyResult) bool {
	if len(list) == 0 || len(list) > LatencyMaxEntries {
		return false
	}
	seen := map[string]bool{}
	for _, r := range list {
		if !latencyIDRe.MatchString(r.Probe) || seen[r.Probe] || r.MedianMS < 0 || r.MedianMS > 3000 || r.Samples < 1 || r.Samples > 20 {
			return false
		}
		seen[r.Probe] = true
	}
	return true
}

// LatencyDialer is the measurement seam (tests): one sample to address for
// the probe host serverName, its duration, or an error.
type LatencyDialer func(ctx context.Context, network, address, serverName string) (time.Duration, error)

// LatencyMinSample: a sample below it to a non-local target is a local
// answer (proxy/TUN/NAT), never the real round trip; it is discarded.
const LatencyMinSample = 3 * time.Millisecond

// TLSHandshakeDialer measures the TLS handshake (after the TCP connect, with
// a plain net.Dialer: no proxy, no relay), the certificate verified against
// serverName (RootCAs nil = the system roots). Nothing is sent after the
// handshake; the connection is closed at once.
func TLSHandshakeDialer(roots *x509.CertPool) LatencyDialer {
	return func(ctx context.Context, network, address, serverName string) (time.Duration, error) {
		d := net.Dialer{}
		raw, err := d.DialContext(ctx, network, address)
		if err != nil {
			return 0, err
		}
		defer raw.Close()
		c := tls.Client(raw, &tls.Config{ServerName: serverName, RootCAs: roots, MinVersion: tls.VersionTLS12})
		start := time.Now()
		if err := c.HandshakeContext(ctx); err != nil {
			return 0, err
		}
		took := time.Since(start)
		c.Close()
		return took, nil
	}
}

// DirectDial is the production dialer: the TLS handshake with the system roots.
var DirectDial = TLSHandshakeDialer(nil)

// LatencyResolver picks one address family for a host: IPv4 when it has
// one, else IPv6 (seam for tests).
type LatencyResolver func(ctx context.Context, host string) (network, ip string, err error)

// SystemResolve uses the system resolver.
func SystemResolve(ctx context.Context, host string) (string, string, error) {
	if ips, err := net.DefaultResolver.LookupIP(ctx, "ip4", host); err == nil && len(ips) > 0 {
		return "tcp4", ips[0].String(), nil
	}
	ips, err := net.DefaultResolver.LookupIP(ctx, "ip6", host)
	if err != nil || len(ips) == 0 {
		return "", "", err
	}
	return "tcp6", ips[0].String(), nil
}

// MeasureLatency measures each probe: samples TCP connects (timeout 3 s
// each, gap apart), median of the successful ones (ms, rounded down).
// Probes with no successful sample are left out.
func MeasureLatency(ctx context.Context, probes []LatencyProbe, resolve LatencyResolver, dial LatencyDialer, samples int, gap time.Duration) []LatencyResult {
	out := []LatencyResult{}
	for _, p := range probes {
		network, ip, err := resolve(ctx, p.Host)
		if err != nil || ip == "" {
			continue
		}
		addr := net.JoinHostPort(ip, strconv.Itoa(p.Port))
		var got []int64
		for i := 0; i < samples; i++ {
			if i > 0 {
				select {
				case <-ctx.Done():
					return out
				case <-time.After(gap):
				}
			}
			sctx, cancel := context.WithTimeout(ctx, 3*time.Second)
			d, err := dial(sctx, network, addr, p.Host)
			cancel()
			if err == nil && d >= LatencyMinSample && d <= 3*time.Second {
				got = append(got, d.Milliseconds())
			}
		}
		if len(got) == 0 {
			continue
		}
		sort.Slice(got, func(i, j int) bool { return got[i] < got[j] })
		med := got[len(got)/2]
		if len(got)%2 == 0 {
			med = (got[len(got)/2-1] + got[len(got)/2]) / 2
		}
		if med > 3000 {
			med = 3000
		}
		out = append(out, LatencyResult{Probe: p.ID, MedianMS: med, Samples: int64(len(got)), Proxied: ProxiedAddress(ip) || ProxyEnv()})
	}
	return out
}
