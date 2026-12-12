package connectivity

import (
	"context"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestLatencyProbesReplyShape(t *testing.T) {
	body := mustParseRecord(t, `{"rev":1,"config":null,"latency_probes":[{"id":"c-de-1","host":"openwises.com","port":443},{"id":"r-de-1","host":"relay-de.openwises.com","port":8443}]}`)
	list, present, ok := takeLatencyProbes(body, true)
	if !ok || !present || len(list) != 2 || list[1].Port != 8443 || body.Has("latency_probes") {
		t.Fatalf("take %v %v %v", list, present, ok)
	}
	// not sent for: the key is dropped, nothing parsed
	body = mustParseRecord(t, `{"latency_probes":"junk"}`)
	if _, present, ok := takeLatencyProbes(body, false); present || !ok || body.Has("latency_probes") {
		t.Fatal("unsent cap parsed")
	}
	for _, s := range []string{
		`{"latency_probes":{}}`,
		`{"latency_probes":[{"id":"c-de-1","host":"openwises.com"}]}`,
		`{"latency_probes":[{"id":"c-de-1","host":"openwises.com","port":0}]}`,
		`{"latency_probes":[{"id":"C DE","host":"openwises.com","port":443}]}`,
		`{"latency_probes":[{"id":"a","host":"x.com","port":1},{"id":"a","host":"y.com","port":2}]}`,
		`{"latency_probes":[{"id":"a","host":"x.com","port":1,"extra":1}]}`,
	} {
		if _, _, ok := takeLatencyProbes(mustParseRecord(t, s), true); ok {
			t.Fatalf("malformed accepted: %s", s)
		}
	}
}

func TestValidLatency(t *testing.T) {
	if !ValidLatency([]LatencyResult{{"c-de-1", 38, 5, false}, {"r-de-1", 41, 5, false}}) {
		t.Fatal("valid refused")
	}
	for _, l := range [][]LatencyResult{nil, {{"c-de-1", 3001, 5, false}}, {{"c-de-1", 1, 0, false}}, {{"c-de-1", 1, 21, false}}, {{"a", 1, 1, false}, {"a", 2, 1, false}}} {
		if ValidLatency(l) {
			t.Fatalf("invalid sent: %v", l)
		}
	}
}

func TestMeasureLatencyMedianAndFailures(t *testing.T) {
	resolve := func(ctx context.Context, host string) (string, string, error) {
		if host == "nowhere.example" {
			return "", "", errors.New("nxdomain")
		}
		return "tcp4", "192.0.2.1", nil
	}
	seq := map[string][]time.Duration{}
	calls := map[string]int{}
	dial := func(ctx context.Context, network, addr, sni string) (time.Duration, error) {
		if network != "tcp4" {
			t.Fatalf("family %s", network)
		}
		i := calls[addr]
		calls[addr]++
		d := seq[addr][i]
		if d < 0 {
			return 0, errors.New("timeout")
		}
		return d, nil
	}
	seq["192.0.2.1:443"] = []time.Duration{40 * time.Millisecond, 38 * time.Millisecond, -1, 90 * time.Millisecond, 39 * time.Millisecond}
	// a sub-3 ms sample is a local answer: discarded (here the 5 samples
	// are 40, 38, timeout, 90, 39 -> median 39 of 4)
	probes := []LatencyProbe{{"c-de-1", "openwises.com", 443}, {"gone", "nowhere.example", 443}}
	got := MeasureLatency(context.Background(), probes, resolve, dial, 5, time.Millisecond)
	if len(got) != 1 || got[0].Probe != "c-de-1" || got[0].Samples != 4 || got[0].MedianMS != 39 {
		t.Fatalf("got %+v", got)
	}
	// every sample failed: no entry
	seq2 := []time.Duration{-1, -1, -1, -1, -1}
	dial2 := func(ctx context.Context, network, addr, sni string) (time.Duration, error) {
		d := seq2[0]
		seq2 = seq2[1:]
		if d < 0 {
			return 0, errors.New("timeout")
		}
		return d, nil
	}
	if got := MeasureLatency(context.Background(), probes[:1], resolve, dial2, 5, time.Millisecond); len(got) != 0 {
		t.Fatalf("failed probe reported: %+v", got)
	}
}

// A local listener that accepts TCP at once (a transparent proxy, TUN or
// NAT answering the handshake) must not produce a sample: no TLS with our
// certificate, nothing reported; a self-signed / MITM certificate fails
// verification the same way.
func TestLatencyLocalAnswersGiveNothing(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close() // TCP accepted instantly, then nothing
		}
	}()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	p, _ := strconv.Atoi(port)
	resolve := func(ctx context.Context, host string) (string, string, error) { return "tcp4", "127.0.0.1", nil }
	got := MeasureLatency(context.Background(), []LatencyProbe{{"c-de-1", "openwises.com", p}}, resolve, DirectDial, 5, time.Millisecond)
	if len(got) != 0 {
		t.Fatalf("local TCP answer reported: %+v", got)
	}
	// a TLS server with a certificate for another name (MITM): verification fails
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	_, port2, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "https://"))
	p2, _ := strconv.Atoi(port2)
	got = MeasureLatency(context.Background(), []LatencyProbe{{"c-de-1", "openwises.com", p2}}, resolve, DirectDial, 3, time.Millisecond)
	if len(got) != 0 {
		t.Fatalf("unverified certificate reported: %+v", got)
	}
	// the same server with its certificate trusted: a real handshake is timed
	// (local, so below 3 ms it would be discarded; the dialer itself works)
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	d, err := TLSHandshakeDialer(pool)(context.Background(), "tcp4", "127.0.0.1:"+port2, "example.com")
	if err != nil || d <= 0 {
		t.Fatalf("verified handshake: %v %v", d, err)
	}
}

func TestLatencyDiscardsSubThreeMillisecondSamples(t *testing.T) {
	resolve := func(ctx context.Context, host string) (string, string, error) { return "tcp4", "192.0.2.1", nil }
	dial := func(ctx context.Context, network, addr, sni string) (time.Duration, error) {
		if sni != "relay-de.openwises.com" {
			t.Fatalf("sni %s", sni)
		}
		return time.Millisecond, nil // always a local answer
	}
	if got := MeasureLatency(context.Background(), []LatencyProbe{{"r-de-1", "relay-de.openwises.com", 8443}}, resolve, dial, 5, time.Millisecond); len(got) != 0 {
		t.Fatalf("sub-3 ms samples reported: %+v", got)
	}
}

func TestLatencyProxiedFlag(t *testing.T) {
	for ip, want := range map[string]bool{"198.18.0.31": true, "198.19.255.1": true, "10.1.2.3": true, "172.16.0.9": true,
		"192.168.1.1": true, "100.64.0.1": true, "127.0.0.1": true, "::1": true, "fd00::1": true,
		"203.0.113.7": false, "95.217.0.1": false, "2a01:4f8::1": false} {
		if ProxiedAddress(ip) != want {
			t.Fatalf("%s proxied=%v", ip, !want)
		}
	}
	dial := func(ctx context.Context, network, addr, sni string) (time.Duration, error) {
		return 40 * time.Millisecond, nil
	}
	probes := []LatencyProbe{{"c-de-1", "openwises.com", 443}}
	fake := func(ctx context.Context, host string) (string, string, error) { return "tcp4", "198.18.0.31", nil }
	public := func(ctx context.Context, host string) (string, string, error) { return "tcp4", "203.0.113.7", nil }
	defer func(f func() bool) { ProxyEnv = f }(ProxyEnv)
	ProxyEnv = func() bool { return false }
	if got := MeasureLatency(context.Background(), probes, fake, dial, 3, time.Millisecond); len(got) != 1 || !got[0].Proxied {
		t.Fatalf("fake-ip not flagged: %+v", got)
	}
	if got := MeasureLatency(context.Background(), probes, public, dial, 3, time.Millisecond); len(got) != 1 || got[0].Proxied {
		t.Fatalf("public flagged: %+v", got)
	}
	ProxyEnv = func() bool { return true }
	if got := MeasureLatency(context.Background(), probes, public, dial, 3, time.Millisecond); len(got) != 1 || !got[0].Proxied {
		t.Fatalf("proxy env not flagged: %+v", got)
	}
}
