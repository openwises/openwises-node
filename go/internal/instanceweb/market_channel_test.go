package instanceweb

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// wsDial opens a client WebSocket to srv+path; returns the conn and status.
func wsDial(t *testing.T, srv *httptest.Server, path string) (net.Conn, *bufio.Reader, int) {
	t.Helper()
	u, _ := url.Parse(srv.URL)
	c, err := net.Dial("tcp", u.Host)
	if err != nil {
		t.Fatal(err)
	}
	k := make([]byte, 16)
	rand.Read(k)
	req := "GET " + path + " HTTP/1.1\r\nHost: node.example.invalid\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: " +
		base64.StdEncoding.EncodeToString(k) + "\r\n\r\n"
	c.Write([]byte(req))
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	return c, br, resp.StatusCode
}

func wsClientSend(c net.Conn, p []byte) {
	h := []byte{0x82}
	if len(p) < 126 {
		h = append(h, 0x80|byte(len(p)))
	} else {
		h = append(h, 0x80|126, byte(len(p)>>8), byte(len(p)))
	}
	m := []byte{1, 2, 3, 4}
	h = append(h, m...)
	q := make([]byte, len(p))
	for i := range p {
		q[i] = p[i] ^ m[i%4]
	}
	c.Write(append(h, q...))
}

func wsClientRead(t *testing.T, br *bufio.Reader) []byte {
	t.Helper()
	var h [2]byte
	if _, err := io.ReadFull(br, h[:]); err != nil {
		t.Fatal(err)
	}
	n := int(h[1] & 0x7f)
	if n == 126 {
		var b [2]byte
		io.ReadFull(br, b[:])
		n = int(binary.BigEndian.Uint16(b[:]))
	}
	p := make([]byte, n)
	io.ReadFull(br, p)
	return p
}

func channelURL(seat string, exp int64, nonce string) string {
	q := url.Values{"seat": {seat}, "act": {"channel"}, "exp": {strconv.FormatInt(exp, 10)}, "n": {nonce}, "sig": {marketSig(marketSecret, seat, "channel", exp, nonce)}}
	return MarketChannelPath + "?" + q.Encode()
}

func TestMarketChannelBridgesToLocalSSHD(t *testing.T) {
	a, _ := marketApp(t)
	ctx := context.Background()
	now := a.nowUnix()
	seat := seatRefN("c")
	if state, err := a.ApplyPlatformOrder(ctx, marketGrant(seatRefN("e"), seat, now+30*86400)); err != nil || state != "applied" {
		t.Fatalf("grant: %q %v", state, err)
	}
	// fake sshd: echoes with a banner
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) { c.Write([]byte("SSH-2.0-fake\r\n")); io.Copy(c, c); c.Close() }(c)
		}
	}()
	t.Setenv("PLATFORM_SSH_LOCAL_ADDR", ln.Addr().String())
	srv := httptest.NewServer(a)
	defer srv.Close()

	// SSH off on the node: refused
	if _, _, code := wsDial(t, srv, channelURL(seat, now+60, strings.Repeat("a1", 16))); code != 409 {
		t.Fatalf("ssh off: %d", code)
	}
	a.Settings.SSHEnabled = true
	if _, err := a.Store.DB.Exec("UPDATE plans SET ssh_access=1"); err != nil {
		t.Fatal(err)
	}
	// bad signature, wrong act, expired, plain GET
	bad := strings.Replace(channelURL(seat, now+60, strings.Repeat("b2", 16)), "sig=", "sig=0", 1)
	for _, p := range []string{bad, strings.Replace(channelURL(seat, now+60, strings.Repeat("b3", 16)), "act=channel", "act=reveal", 1),
		channelURL(seat, now-1, strings.Repeat("b4", 16))} {
		if _, _, code := wsDial(t, srv, p); code != 403 {
			t.Fatalf("%s: %d", p, code)
		}
	}
	if r := marketGet(a, channelURL(seat, now+60, strings.Repeat("b5", 16))); r.Code != 400 {
		t.Fatalf("no upgrade: %d", r.Code)
	}
	// a channel link never opens the key page
	if r := marketGet(a, strings.Replace(channelURL(seat, now+60, strings.Repeat("b6", 16)), MarketChannelPath, MarketKeyPath, 1)); r.Code != 403 || strings.Contains(styleBlockRE.ReplaceAllString(r.Body.String(), ""), "sk-") {
		t.Fatalf("channel link on /market/key: %d", r.Code)
	}
	// good link: bridged both ways
	good := channelURL(seat, now+60, strings.Repeat("c7", 16))
	c, br, code := wsDial(t, srv, good)
	if code != 101 {
		t.Fatalf("upgrade: %d", code)
	}
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if got := string(wsClientRead(t, br)); got != "SSH-2.0-fake\r\n" {
		t.Fatalf("banner %q", got)
	}
	wsClientSend(c, []byte("hello"))
	if got := string(wsClientRead(t, br)); got != "hello" {
		t.Fatalf("echo %q", got)
	}
	big := []byte(strings.Repeat("x", 3000))
	wsClientSend(c, big)
	var got []byte
	for len(got) < len(big) {
		got = append(got, wsClientRead(t, br)...)
	}
	if string(got) != string(big) {
		t.Fatal("big echo")
	}
	c.Close()
	// the same link cannot open a second connection
	if _, _, code := wsDial(t, srv, good); code != 403 {
		t.Fatalf("reused link: %d", code)
	}
	// expired seat: refused
	a.Store.DB.Exec("UPDATE users SET expires_at=1")
	if _, _, code := wsDial(t, srv, channelURL(seat, now+60, strings.Repeat("d8", 16))); code != 409 {
		t.Fatalf("expired seat: %d", code)
	}
}

func TestDesktopProfileUsesOriginWhenNoPublicSSHHost(t *testing.T) {
	a, _ := marketApp(t)
	a.Settings.SSHEnabled = true
	a.Settings.SSHHost = "<服务器IP>"
	a.Settings.BaseURL = "https://ows0123.openwises.com"
	a.LookupHome = func(string) (string, bool) { return "/home/u_x", true }
	p := a.desktopProfile(map[string]any{"username": "alice", "status": "active", "ssh_access": 1}, nil, a.nowUnix())
	ssh := p["ssh"].(map[string]any)
	if ssh["host"] != "ows0123.openwises.com" {
		t.Fatalf("host %v", ssh["host"])
	}
	for _, m := range p["readiness"].(map[string]any)["missing"].([]any) {
		if m == "ssh_not_configured" || m == "ssh_not_allowed" {
			t.Fatalf("missing %v", m)
		}
	}
}

// Every refusal leaves one log line with the seat prefix and a reason code,
// never the signature or a secret.
func TestMarketChannelRefusalsAreLogged(t *testing.T) {
	a, _ := marketApp(t)
	var mu sync.Mutex
	var lines []string
	a.Logf = func(f string, args ...any) { mu.Lock(); lines = append(lines, fmt.Sprintf(f, args...)); mu.Unlock() }
	ctx := context.Background()
	now := a.nowUnix()
	seat := seatRefN("d")
	if state, err := a.ApplyPlatformOrder(ctx, marketGrant(seatRefN("f"), seat, now+30*86400)); err != nil || state != "applied" {
		t.Fatalf("grant: %q %v", state, err)
	}
	srv := httptest.NewServer(a)
	defer srv.Close()
	wsDial(t, srv, channelURL(seat, now+60, strings.Repeat("d1", 16))) // SSH off
	bad := strings.Replace(channelURL(seat, now+60, strings.Repeat("d2", 16)), "sig=", "sig=0", 1)
	wsDial(t, srv, bad)
	wsDial(t, srv, channelURL(seat, now-1, strings.Repeat("d3", 16)))
	marketGet(a, channelURL(seat, now+60, strings.Repeat("d4", 16)))
	mu.Lock()
	all := strings.Join(lines, "\n")
	mu.Unlock()
	for _, want := range []string{"reason=no_ssh", "reason=bad_sig", "reason=expired", "reason=not_upgrade", `seat="` + seat[:16] + `"`} {
		if !strings.Contains(all, want) {
			t.Fatalf("missing %q in:\n%s", want, all)
		}
	}
	if strings.Contains(all, "sig=") || strings.Contains(all, "secret") {
		t.Fatalf("a refusal line leaks link data:\n%s", all)
	}
}

// styleBlockRE drops inline stylesheets before key scans: CSS words such as
// mask-image contain "sk-" (design system, 2026-12-11).
var styleBlockRE = regexp.MustCompile(`(?s)<style[^>]*>.*?</style>`)
