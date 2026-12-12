package instanceweb

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func streamURL(seat string, exp int64, nonce string) string {
	return strings.Replace(channelURL(seat, exp, nonce), MarketChannelPath, MarketStreamPrefix+"open", 1)
}

// streamApp: a seat with SSH on, the given backend as the local sshd.
func streamApp(t *testing.T, backend string) (*App, *httptest.Server, string) {
	t.Helper()
	a, _ := marketApp(t)
	now := a.nowUnix()
	seat := seatRefN("c")
	if state, err := a.ApplyPlatformOrder(context.Background(), marketGrant(seatRefN("e"), seat, now+30*86400)); err != nil || state != "applied" {
		t.Fatalf("grant: %q %v", state, err)
	}
	a.Settings.SSHEnabled = true
	if _, err := a.Store.DB.Exec("UPDATE plans SET ssh_access=1"); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PLATFORM_SSH_LOCAL_ADDR", backend)
	srv := httptest.NewServer(a)
	t.Cleanup(srv.Close)
	return a, srv, seat
}

func echoSSHD(t *testing.T) string {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) { c.Write([]byte("SSH-2.0-fake\r\n")); io.Copy(c, c); c.Close() }(c)
		}
	}()
	return ln.Addr().String()
}

func streamOpen(t *testing.T, srv *httptest.Server, path string) (string, int) {
	t.Helper()
	resp, err := http.Post(srv.URL+path, "application/octet-stream", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var d struct {
		SID       string `json:"sid"`
		Keepalive int    `json:"keepalive"`
		Idle      int    `json:"idle"`
		UpMax     int    `json:"up_max"`
	}
	if resp.StatusCode == 200 {
		if json.NewDecoder(resp.Body).Decode(&d) != nil || len(d.SID) != 64 || d.Keepalive != 15 || d.Idle != 60 || d.UpMax != 65536 {
			t.Fatalf("open reply %+v", d)
		}
	}
	return d.SID, resp.StatusCode
}

func streamUp(t *testing.T, srv *httptest.Server, sid string, q string, body []byte) int {
	t.Helper()
	resp, err := http.Post(srv.URL+MarketStreamPrefix+sid+"/up?"+q, "application/octet-stream", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

// frame reader for the down body
func readFrame(br *bufio.Reader) (byte, []byte, error) {
	var h [5]byte
	if _, err := io.ReadFull(br, h[:]); err != nil {
		return 0, nil, err
	}
	p := make([]byte, binary.BigEndian.Uint32(h[1:]))
	_, err := io.ReadFull(br, p)
	return h[0], p, err
}

// streamConn is a test client: a net.Conn over the HTTPS stream, with
// sequence numbers, acks and down reconnects from the received offset.
type streamConn struct {
	t      *testing.T
	srv    *httptest.Server
	sid    string
	mu     sync.Mutex
	seq    int64
	got    int64
	acked  int64
	pr     *io.PipeReader
	pw     *io.PipeWriter
	cancel func()
	drops  int // reconnects to make (test of a dropped down stream)
}

func newStreamConn(t *testing.T, srv *httptest.Server, sid string, drops int) *streamConn {
	c := &streamConn{t: t, srv: srv, sid: sid, drops: drops}
	c.pr, c.pw = io.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	c.cancel = cancel
	go c.down(ctx)
	return c
}

func (c *streamConn) down(ctx context.Context) {
	for ctx.Err() == nil {
		req, _ := http.NewRequestWithContext(ctx, "GET", fmt.Sprintf("%s%s%s/down?from=%d", c.srv.URL, MarketStreamPrefix, c.sid, c.got), nil)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			c.pw.CloseWithError(err)
			return
		}
		if resp.StatusCode != 200 {
			resp.Body.Close()
			c.pw.CloseWithError(fmt.Errorf("down %d", resp.StatusCode))
			return
		}
		br := bufio.NewReader(resp.Body)
		frames := 0
		for {
			typ, p, err := readFrame(br)
			if err != nil {
				break // dropped: reconnect from what we have
			}
			if typ == streamFrameEnd {
				resp.Body.Close()
				c.pw.Close()
				return
			}
			if typ != streamFrameData {
				continue
			}
			if _, err := c.pw.Write(p); err != nil {
				resp.Body.Close()
				return
			}
			c.mu.Lock()
			c.got += int64(len(p))
			ack := c.got-c.acked >= 256<<10
			if ack {
				c.acked = c.got
			}
			c.mu.Unlock()
			if ack {
				go streamUp(c.t, c.srv, c.sid, fmt.Sprintf("ack=%d", c.acked), nil)
			}
			frames++
			c.mu.Lock()
			drop := c.drops > 0 && frames >= 2
			if drop {
				c.drops--
			}
			c.mu.Unlock()
			if drop {
				break
			}
		}
		resp.Body.Close()
	}
}

func (c *streamConn) Read(p []byte) (int, error) { return c.pr.Read(p) }
func (c *streamConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for off := 0; off < len(p); off += streamUpMax {
		end := off + streamUpMax
		if end > len(p) {
			end = len(p)
		}
		seq := c.seq
		code := streamUp(c.t, c.srv, c.sid, fmt.Sprintf("seq=%d", seq), p[off:end])
		// a retry of the same piece is a no-op
		if code == 204 {
			code = streamUp(c.t, c.srv, c.sid, fmt.Sprintf("seq=%d", seq), p[off:end])
		}
		if code != 204 {
			return off, fmt.Errorf("up %d", code)
		}
		c.seq++
	}
	return len(p), nil
}
func (c *streamConn) Close() error {
	c.cancel()
	req, _ := http.NewRequest("DELETE", c.srv.URL+MarketStreamPrefix+c.sid, nil)
	if resp, err := http.DefaultClient.Do(req); err == nil {
		resp.Body.Close()
	}
	return nil
}
func (c *streamConn) LocalAddr() net.Addr                { return &net.TCPAddr{} }
func (c *streamConn) RemoteAddr() net.Addr               { return &net.TCPAddr{} }
func (c *streamConn) SetDeadline(t time.Time) error      { return nil }
func (c *streamConn) SetReadDeadline(t time.Time) error  { return nil }
func (c *streamConn) SetWriteDeadline(t time.Time) error { return nil }

// a real SSH server (key login, "exec" runs a tiny command set)
func realSSHD(t *testing.T) (string, ssh.Signer) {
	_, hk, _ := ed25519.GenerateKey(rand.Reader)
	host, _ := ssh.NewSignerFromKey(hk)
	_, uk, _ := ed25519.GenerateKey(rand.Reader)
	user, _ := ssh.NewSignerFromKey(uk)
	want := string(user.PublicKey().Marshal())
	cfg := &ssh.ServerConfig{PublicKeyCallback: func(_ ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
		if string(k.Marshal()) == want {
			return nil, nil
		}
		return nil, errors.New("no")
	}}
	cfg.AddHostKey(host)
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				_, chans, reqs, err := ssh.NewServerConn(c, cfg)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(reqs)
				for nc := range chans {
					ch, creqs, _ := nc.Accept()
					go func() {
						for rq := range creqs {
							if rq.Type != "exec" {
								rq.Reply(false, nil)
								continue
							}
							rq.Reply(true, nil)
							cmd := string(rq.Payload[4:])
							switch {
							case cmd == "cat":
								io.Copy(ch, ch)
							case strings.HasPrefix(cmd, "bytes "):
								var n int
								fmt.Sscan(cmd[6:], &n)
								b := make([]byte, n)
								for i := range b {
									b[i] = byte(i * 7)
								}
								ch.Write(b)
							default:
								ch.Write([]byte("hello " + cmd))
							}
							ch.SendRequest("exit-status", false, []byte{0, 0, 0, 0})
							ch.Close()
						}
					}()
				}
			}(c)
		}
	}()
	return ln.Addr().String(), user
}

func sshOver(t *testing.T, c net.Conn, user ssh.Signer) *ssh.Client {
	t.Helper()
	sc, chans, reqs, err := ssh.NewClientConn(c, "node", &ssh.ClientConfig{User: "seat", Auth: []ssh.AuthMethod{ssh.PublicKeys(user)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 20 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	return ssh.NewClient(sc, chans, reqs)
}

// A real SSH session over the fallback, including a 6 MiB download (more
// than the node's 4 MiB down buffer: acks release it) and a dropped down
// stream that reconnects from the received offset without losing a byte.
func TestMarketStreamLoopbackSSH(t *testing.T) {
	addr, user := realSSHD(t)
	a, srv, seat := streamApp(t, addr)
	now := a.nowUnix()
	for i, drops := range []int{0, 3} {
		sid, code := streamOpen(t, srv, streamURL(seat, now+60, strings.Repeat(fmt.Sprintf("d%d", i), 16)))
		if code != 200 {
			t.Fatalf("open %d", code)
		}
		c := newStreamConn(t, srv, sid, drops)
		cl := sshOver(t, c, user)
		s, _ := cl.NewSession()
		out, err := s.Output("whoami")
		if err != nil || string(out) != "hello whoami" {
			t.Fatalf("exec: %q %v", out, err)
		}
		s, _ = cl.NewSession()
		out, err = s.Output("bytes 6291456")
		if err != nil || len(out) != 6291456 {
			t.Fatalf("download: %d %v", len(out), err)
		}
		for j := range out {
			if out[j] != byte(j*7) {
				t.Fatalf("byte %d wrong (drops %d)", j, drops)
			}
		}
		s, _ = cl.NewSession()
		s.Stdin = bytes.NewReader(bytes.Repeat([]byte("up"), 100000))
		out, err = s.Output("cat")
		if err != nil || len(out) != 200000 {
			t.Fatalf("upload echo: %d %v", len(out), err)
		}
		cl.Close()
		c.Close()
		if _, code := streams.lookup(sid); code != http.StatusGone {
			t.Fatalf("after close: %d", code)
		}
	}
	// the opens are audited like the WS channel (seat activity)
	rows, _ := a.Store.Rows(context.Background(), "SELECT COUNT(*) AS n FROM audit_log WHERE action='market.channel_opened' AND target=?", seat)
	if n, _ := toInt64(rows[0]["n"]); n != 2 {
		t.Fatalf("audit %d", n)
	}
}

// Up pieces: applied in seq order, early ones held, duplicates ignored,
// too far ahead refused; down replays from "from"; 416 outside the buffer.
func TestMarketStreamOrderingRetryAndReplay(t *testing.T) {
	a, srv, seat := streamApp(t, echoSSHD(t))
	now := a.nowUnix()
	sid, code := streamOpen(t, srv, streamURL(seat, now+60, strings.Repeat("e1", 16)))
	if code != 200 {
		t.Fatalf("open %d", code)
	}
	for _, x := range []struct {
		q    string
		body string
		want int
	}{{"seq=2", "C", 204}, {"seq=1", "B", 204}, {"seq=17", "X", 409}, {"seq=0", "A", 204}, {"seq=0", "A", 204}, {"seq=1", "B", 204},
		{"seq=3", "D", 204}, {"seq=-1", "", 400}, {"", "Z", 400}} {
		if got := streamUp(t, srv, sid, x.q, []byte(x.body)); got != x.want {
			t.Fatalf("%s: %d want %d", x.q, got, x.want)
		}
	}
	if got := streamUp(t, srv, sid, "seq=4", make([]byte, streamUpMax+1)); got != 413 {
		t.Fatalf("too big: %d", got)
	}
	want := "SSH-2.0-fake\r\nABCD"
	read := func(from int) string {
		resp, err := http.Get(fmt.Sprintf("%s%s%s/down?from=%d", srv.URL, MarketStreamPrefix, sid, from))
		if err != nil || resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "application/octet-stream" {
			t.Fatalf("down: %v %v", resp, err)
		}
		defer resp.Body.Close()
		br := bufio.NewReader(resp.Body)
		var got []byte
		for len(got) < len(want)-from {
			typ, p, err := readFrame(br)
			if err != nil {
				t.Fatal(err)
			}
			if typ == streamFrameData {
				got = append(got, p...)
			}
		}
		return string(got)
	}
	if got := read(0); got != want {
		t.Fatalf("down %q", got)
	}
	if got := read(5); got != want[5:] { // a reconnect from a received offset
		t.Fatalf("replay %q", got)
	}
	if got := streamUp(t, srv, sid, "ack=10", nil); got != 204 {
		t.Fatalf("ack %d", got)
	}
	resp, _ := http.Get(srv.URL + MarketStreamPrefix + sid + "/down?from=3")
	if resp.StatusCode != 416 {
		t.Fatalf("released data replayed: %d", resp.StatusCode)
	}
	resp.Body.Close()
	req, _ := http.NewRequest("DELETE", srv.URL+MarketStreamPrefix+sid, nil)
	if resp, _ := http.DefaultClient.Do(req); resp.StatusCode != 204 {
		t.Fatalf("close %d", resp.StatusCode)
	}
	if got := streamUp(t, srv, sid, "seq=4", []byte("E")); got != 410 {
		t.Fatalf("after close: %d", got)
	}
	if got := streamUp(t, srv, strings.Repeat("0", 64), "seq=0", nil); got != 404 {
		t.Fatalf("unknown: %d", got)
	}
}

// Same link checks as the WS channel; a link opens one stream; per-seat cap.
func TestMarketStreamOpenChecks(t *testing.T) {
	a, srv, seat := streamApp(t, echoSSHD(t))
	now := a.nowUnix()
	bad := strings.Replace(streamURL(seat, now+60, strings.Repeat("f2", 16)), "sig=", "sig=0", 1)
	for _, p := range []string{bad, streamURL(seat, now-1, strings.Repeat("f3", 16)),
		strings.Replace(streamURL(seat, now+60, strings.Repeat("f4", 16)), "act=channel", "act=reveal", 1)} {
		if _, code := streamOpen(t, srv, p); code != 403 {
			t.Fatalf("%s: %d", p, code)
		}
	}
	if resp, _ := http.Get(srv.URL + streamURL(seat, now+60, strings.Repeat("f5", 16))); resp.StatusCode != 405 {
		t.Fatalf("GET open: %d", resp.StatusCode)
	}
	one := streamURL(seat, now+60, strings.Repeat("f6", 16))
	if _, code := streamOpen(t, srv, one); code != 200 {
		t.Fatalf("open %d", code)
	}
	if _, code := streamOpen(t, srv, one); code != 403 {
		t.Fatalf("link reused: %d", code)
	}
	for i := 1; i < streamPerSeat; i++ {
		if _, code := streamOpen(t, srv, streamURL(seat, now+60, strings.Repeat(fmt.Sprintf("%02x", i), 16))); code != 200 {
			t.Fatalf("open %d: %d", i, code)
		}
	}
	if _, code := streamOpen(t, srv, streamURL(seat, now+60, strings.Repeat("ee", 16))); code != 429 {
		t.Fatalf("over the seat cap: %d", code)
	}
	a.Settings.SSHEnabled = false
	streams.mu.Lock()
	for sid, s := range streams.live {
		streams.mu.Unlock()
		streams.close(sid, s)
		streams.mu.Lock()
	}
	streams.mu.Unlock()
	if _, code := streamOpen(t, srv, streamURL(seat, now+60, strings.Repeat("ef", 16))); code != 409 {
		t.Fatalf("ssh off: %d", code)
	}
}

// Keepalive frames while idle; closed after the idle time with no reader.
func TestMarketStreamKeepaliveAndIdle(t *testing.T) {
	a, srv, seat := streamApp(t, echoSSHD(t))
	now := a.nowUnix()
	sid, _ := streamOpen(t, srv, streamURL(seat, now+60, strings.Repeat("a9", 16)))
	resp, err := http.Get(srv.URL + MarketStreamPrefix + sid + "/down")
	if err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(resp.Body)
	typ, p, _ := readFrame(br) // the banner
	if typ != streamFrameData || !strings.HasPrefix(string(p), "SSH-2.0") {
		t.Fatalf("first frame %d %q", typ, p)
	}
	start := time.Now()
	if typ, _, err := readFrame(br); err != nil || typ != streamFrameKeepalive || time.Since(start) < 14*time.Second {
		t.Fatalf("keepalive %d %v after %v", typ, err, time.Since(start))
	}
	resp.Body.Close()
	// once the reader is gone, a clock past the idle time: closed within the reaper tick
	t.Cleanup(func() { streams.skew.Store(0) })
	for i := 0; i < 50; i++ {
		s, _ := streams.lookup(sid)
		s.mu.Lock()
		r := s.readers
		s.mu.Unlock()
		if r == 0 {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	streams.skew.Store(int64(2 * streamIdle))
	for i := 0; i < 50; i++ {
		if _, code := streams.lookup(sid); code == http.StatusGone {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("idle stream not closed")
}
