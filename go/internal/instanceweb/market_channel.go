package instanceweb

// market_channel.go (owner 2026-11-14): SSH to a seat's workspace through the
// node's own HTTPS origin, so OpenWises Desktop needs no open port and no
// router change. GET /market/channel?seat&act=channel&exp&n&sig is a
// WebSocket: the centre signs the one-time link (same secret and signature as
// /market/key) for the buyer's own seat; the node checks it, uses up the
// nonce, and joins the socket to the local sshd. sshd stays key-only; the
// link only opens the transport, the buyer's key still logs in.

import (
	"bufio"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	MarketChannelPath = "/market/channel"
	marketActChannel  = "channel"
	wsGUID            = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
	wsMaxFrame        = 1 << 20
)

func init() {
	registerRoutes(route{methods("GET"), exact(MarketChannelPath), (*App).handleMarketChannel})
}

// channelSSHAddr is the local sshd the channel joins (PLATFORM_SSH_LOCAL_ADDR,
// default 127.0.0.1:<PLATFORM_SSH_PORT>). Only loopback addresses are used.
func (a *App) channelSSHAddr() string {
	if v := strings.TrimSpace(os.Getenv("PLATFORM_SSH_LOCAL_ADDR")); v != "" {
		if h, _, err := net.SplitHostPort(v); err == nil && (h == "127.0.0.1" || h == "::1" || h == "localhost") {
			return v
		}
	}
	p := a.Settings.SSHPort
	if p < 1 || p > 65535 {
		p = 22
	}
	return net.JoinHostPort("127.0.0.1", itoa(p))
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

// handleMarketChannel checks the link, then upgrades and bridges.
func (a *App) handleMarketChannel(w http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
	ctx := r.Context()
	q := r.URL.Query()
	// Every refusal is one log line (owner 2026-11-20: silent refusals cost
	// hours): seat prefix, reason, client, agent; never the link or a secret.
	deny := func(code int, reason string) (*response, error) {
		seat := q.Get("seat")
		if len(seat) > 16 {
			seat = seat[:16]
		}
		ua := r.UserAgent()
		if len(ua) > 120 {
			ua = ua[:120]
		}
		a.logf("instance: market channel refused seat=%q reason=%s status=%d ip=%s ua=%q", seat, reason, code, clientIP(r), ua)
		return textResponse(code, http.StatusText(code)), nil
	}
	if !headerHas(r.Header, "Connection", "upgrade") || !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") ||
		r.Header.Get("Sec-WebSocket-Version") != "13" || r.Header.Get("Sec-WebSocket-Key") == "" {
		return deny(http.StatusBadRequest, "not_upgrade")
	}
	backend, code, reason, link, err := a.channelOpen(ctx, q.Get)
	if err != nil {
		return nil, err
	}
	if backend == nil {
		return deny(code, reason)
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		backend.Close()
		return deny(http.StatusInternalServerError, "no_hijack")
	}
	conn, rw, err := hj.Hijack()
	if err != nil {
		backend.Close()
		return nil, err
	}
	sum := sha1.Sum([]byte(r.Header.Get("Sec-WebSocket-Key") + wsGUID))
	_, err = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " +
		base64.StdEncoding.EncodeToString(sum[:]) + "\r\n" + seatNetHeader(a.seatNetUpstream(ctx)) + "\r\n")
	if err == nil {
		err = rw.Flush()
	}
	if err != nil {
		conn.Close()
		backend.Close()
		return nil, nil
	}
	_ = a.audit(ctx, nil, "market:"+link.seat, "market.channel_opened", link.seat, "workspace SSH channel opened through the node origin")
	go wsBridge(conn, rw.Reader, backend)
	return nil, nil
}

func headerHas(h http.Header, name, token string) bool {
	for _, v := range h.Values(name) {
		for _, p := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(p), token) {
				return true
			}
		}
	}
	return false
}

// wsBridge copies binary WebSocket frames (client, masked) to backend and
// backend bytes back as binary frames, until either side closes.
func wsBridge(conn net.Conn, br *bufio.Reader, backend net.Conn) {
	var once sync.Once
	closeAll := func() { once.Do(func() { conn.Close(); backend.Close() }) }
	defer closeAll()
	var wmu sync.Mutex
	write := func(op byte, p []byte) error {
		wmu.Lock()
		defer wmu.Unlock()
		_ = conn.SetWriteDeadline(time.Now().Add(60 * time.Second))
		_, err := conn.Write(wsFrame(op, p))
		return err
	}
	go func() {
		defer closeAll()
		buf := make([]byte, 32<<10)
		for {
			n, err := backend.Read(buf)
			if n > 0 {
				if write(0x2, buf[:n]) != nil {
					return
				}
			}
			if err != nil {
				_ = write(0x8, []byte{0x03, 0xe8})
				return
			}
		}
	}()
	for {
		op, payload, err := wsReadFrame(br)
		if err != nil {
			return
		}
		switch op {
		case 0x0, 0x1, 0x2:
			if _, err := backend.Write(payload); err != nil {
				return
			}
		case 0x8:
			_ = write(0x8, payload)
			return
		case 0x9:
			_ = write(0xA, payload)
		}
	}
}

func wsFrame(op byte, p []byte) []byte {
	h := []byte{0x80 | op}
	switch n := len(p); {
	case n < 126:
		h = append(h, byte(n))
	case n < 65536:
		h = append(h, 126, byte(n>>8), byte(n))
	default:
		var b [8]byte
		binary.BigEndian.PutUint64(b[:], uint64(n))
		h = append(append(h, 127), b[:]...)
	}
	return append(h, p...)
}

var errWSFrame = errors.New("bad websocket frame")

// wsReadFrame reads one client frame; clients must mask (RFC 6455 5.1).
func wsReadFrame(r *bufio.Reader) (byte, []byte, error) {
	var h [2]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return 0, nil, err
	}
	op := h[0] & 0x0f
	if h[1]&0x80 == 0 {
		return 0, nil, errWSFrame
	}
	n := uint64(h[1] & 0x7f)
	switch n {
	case 126:
		var b [2]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return 0, nil, err
		}
		n = uint64(binary.BigEndian.Uint16(b[:]))
	case 127:
		var b [8]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return 0, nil, err
		}
		n = binary.BigEndian.Uint64(b[:])
	}
	if n > wsMaxFrame {
		return 0, nil, errWSFrame
	}
	var mask [4]byte
	if _, err := io.ReadFull(r, mask[:]); err != nil {
		return 0, nil, err
	}
	p := make([]byte, n)
	if _, err := io.ReadFull(r, p); err != nil {
		return 0, nil, err
	}
	for i := range p {
		p[i] ^= mask[i%4]
	}
	return op, p, nil
}

// seatNetHeader is the X-OW-Seat-Net line of the 101 answer ("" = none).
func seatNetHeader(st string) string {
	if st == "" {
		return ""
	}
	return "X-OW-Seat-Net: " + st + "\r\n"
}

// channelOpen runs the /market/channel checks on a link (act, signature,
// seat state, one-time nonce) and dials the local sshd. It returns the
// backend, or the refusal status and reason; err is an internal error. Used by
// the node's own channel and by relay legs (relay_legs.go).
func (a *App) channelOpen(ctx context.Context, get func(string) string) (net.Conn, int, string, *marketLink, error) {
	if get("act") != marketActChannel {
		return nil, http.StatusForbidden, "bad_act", nil, nil
	}
	link, ok := a.checkMarketLink(ctx, get)
	if !ok {
		reason := "bad_sig"
		if exp, err := strconv.ParseInt(get("exp"), 10, 64); err == nil && exp <= a.nowUnix() {
			reason = "expired"
		}
		return nil, http.StatusForbidden, reason, nil, nil
	}
	u, err := a.usrGetUser(ctx, a.Store.DB, link.uid)
	if err != nil {
		return nil, 0, "", nil, err
	}
	var plan map[string]any
	if u != nil {
		if plan, err = usrGetPlan(ctx, a.Store.DB, u["plan_id"]); err != nil {
			return nil, 0, "", nil, err
		}
	}
	if u == nil || pyStr(u["status"]) != "active" || (truthy(u["expires_at"]) && usrInt(u["expires_at"]) <= a.nowUnix()) ||
		!a.Settings.SSHEnabled || !effectiveSSH(u, plan) {
		reason := "no_ssh"
		if u == nil {
			reason = "no_user"
		} else if pyStr(u["status"]) != "active" || (truthy(u["expires_at"]) && usrInt(u["expires_at"]) <= a.nowUnix()) {
			reason = "inactive"
		}
		return nil, http.StatusConflict, reason, nil, nil
	}
	// Seat network self-check: never open a seat onto a dead local gateway.
	// Refused before the nonce is spent, so the same link works once it is back.
	if !a.seatNetGateway(ctx) {
		return nil, http.StatusServiceUnavailable, "seat_net_gateway", nil, nil
	}
	// Use up the nonce: a link opens exactly one connection.
	if _, err := a.Store.DB.ExecContext(ctx, "DELETE FROM market_nonces WHERE expires_at<?", a.nowUnix()); err != nil {
		return nil, 0, "", nil, err
	}
	if _, err := a.Store.DB.ExecContext(ctx, "INSERT INTO market_nonces(nonce,expires_at) VALUES(?,?)", link.nonce, link.exp); err != nil {
		return nil, http.StatusForbidden, "nonce_reused", nil, nil
	}
	backend, err := net.DialTimeout("tcp", a.channelSSHAddr(), 5*time.Second)
	if err != nil {
		a.logf("instance: market channel %s: sshd: %v", link.seat, err)
		return nil, http.StatusServiceUnavailable, "sshd_unreachable", nil, nil
	}
	return backend, 0, "", link, nil
}
