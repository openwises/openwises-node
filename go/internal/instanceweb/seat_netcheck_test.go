package instanceweb

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

// Node 1.0.27 seat network self-check: a seat channel never opens onto a dead
// API path. Local gateway down -> 503 seat_net_gateway, nonce not spent (the
// same link works once the gateway is back); upstream unreachable -> the
// channel opens (shell still works) and says so in X-OW-Seat-Net.
func TestSeatNetCheckBeforeChannelOpens(t *testing.T) {
	a, _ := marketApp(t)
	var mu sync.Mutex
	var lines []string
	a.Logf = func(f string, args ...any) { mu.Lock(); lines = append(lines, fmt.Sprintf(f, args...)); mu.Unlock() }
	ctx := context.Background()
	now := a.nowUnix()
	seat := seatRefN("a")
	if state, err := a.ApplyPlatformOrder(ctx, marketGrant(seatRefN("b"), seat, now+30*86400)); err != nil || state != "applied" {
		t.Fatalf("grant: %q %v", state, err)
	}
	a.Settings.SSHEnabled = true
	if _, err := a.Store.DB.Exec("UPDATE plans SET ssh_access=1"); err != nil {
		t.Fatal(err)
	}
	sshd, _ := net.Listen("tcp", "127.0.0.1:0")
	defer sshd.Close()
	go func() {
		for {
			c, err := sshd.Accept()
			if err != nil {
				return
			}
			c.Write([]byte("SSH-2.0-fake\r\n"))
		}
	}()
	t.Setenv("PLATFORM_SSH_LOCAL_ADDR", sshd.Addr().String())

	// a gateway address nothing listens on
	dead, _ := net.Listen("tcp", "127.0.0.1:0")
	deadAddr := dead.Addr().String()
	dead.Close()
	a.Settings.WorkspaceGatewayURL = "http://" + deadAddr
	upDead, _ := net.Listen("tcp", "127.0.0.1:0")
	upDeadAddr := upDead.Addr().String()
	upDead.Close()
	old := SeatNetUpstreamAddr
	SeatNetUpstreamAddr = upDeadAddr
	defer func() { SeatNetUpstreamAddr = old }()

	srv := httptest.NewServer(a)
	defer srv.Close()
	link := channelURL(seat, now+60, strings.Repeat("e1", 16))
	if _, _, code := wsDial(t, srv, link); code != 503 {
		t.Fatalf("gateway down: want 503, got %d", code)
	}
	mu.Lock()
	all := strings.Join(lines, "\n")
	mu.Unlock()
	if !strings.Contains(all, "reason=seat_net_gateway") {
		t.Fatalf("no seat_net_gateway log line:\n%s", all)
	}

	// gateway back (same address): the same link still opens (nonce not spent)
	gw, err := net.Listen("tcp", deadAddr)
	if err != nil {
		t.Skip("port reuse not possible here:", err)
	}
	defer gw.Close()
	go func() {
		for {
			c, err := gw.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	c, br, code, hdr := wsDialHeader(t, srv, link)
	if code != 101 {
		t.Fatalf("gateway up: want 101, got %d", code)
	}
	if hdr != "upstream_unreachable" {
		t.Fatalf("X-OW-Seat-Net %q, want upstream_unreachable", hdr)
	}
	c.SetDeadline(time.Now().Add(3 * time.Second))
	if got := string(wsClientRead(t, br)); got != "SSH-2.0-fake\r\n" {
		t.Fatalf("banner %q", got)
	}
	c.Close()

	// upstream reachable: header ok (after the cached result expires)
	up, _ := net.Listen("tcp", "127.0.0.1:0")
	defer up.Close()
	go func() {
		for {
			c, err := up.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	SeatNetUpstreamAddr = up.Addr().String()
	a.seatNet.reset()
	_, _, code, hdr = wsDialHeader(t, srv, channelURL(seat, now+60, strings.Repeat("e2", 16)))
	if code != 101 || hdr != "ok" {
		t.Fatalf("all ok: %d %q", code, hdr)
	}
}

func wsDialHeader(t *testing.T, srv *httptest.Server, path string) (net.Conn, *bufio.Reader, int, string) {
	t.Helper()
	u, _ := url.Parse(srv.URL)
	c, err := net.Dial("tcp", u.Host)
	if err != nil {
		t.Fatal(err)
	}
	c.Write([]byte("GET " + path + " HTTP/1.1\r\nHost: node.example.invalid\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"))
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	return c, br, resp.StatusCode, resp.Header.Get("X-OW-Seat-Net")
}
