package instanceweb

// Seat network self-check (node 1.0.27): before a seat channel opens (node
// origin WebSocket, HTTPS stream fallback and relay legs all go through
// channelOpen), the node checks the seat's own API path.
//
//   - Local gateway (PLATFORM_WORKSPACE_GATEWAY_URL, the in-machine proxy the
//     seat's Claude talks to): it must accept a TCP connection. If not, the
//     channel is refused with 503 seat_net_gateway before the one-time nonce
//     is spent, so the client may retry the same link once the gateway is up.
//   - Upstream (SeatNetUpstreamAddr): checked for information only. The
//     channel still opens (the shell works without it) and the WebSocket
//     answer carries X-OW-Seat-Net: ok | upstream_unreachable.
//
// Results are cached (ok gateway 15 s, upstream 60 s) so opening seats stays
// fast; a failed gateway check is not cached.

import (
	"context"
	"net"
	"net/url"
	"strings"
	"sync"
	"time"
)

// SeatNetUpstreamAddr is the host:port the upstream check dials.
var SeatNetUpstreamAddr = "api.anthropic.com:443"

const (
	seatNetGatewayTTL  = 15 * time.Second
	seatNetUpstreamTTL = 60 * time.Second
	seatNetDialTimeout = 3 * time.Second
)

type seatNetState struct {
	mu      sync.Mutex
	gwOK    time.Time
	upAt    time.Time
	upState string
}

func (s *seatNetState) reset() {
	s.mu.Lock()
	s.gwOK, s.upAt, s.upState = time.Time{}, time.Time{}, ""
	s.mu.Unlock()
}

func seatNetDial(ctx context.Context, addr string) bool {
	d := net.Dialer{Timeout: seatNetDialTimeout}
	c, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return false
	}
	c.Close()
	return true
}

// seatNetGatewayAddr is host:port of the workspace gateway URL ("" = none).
func (a *App) seatNetGatewayAddr() string {
	raw := strings.TrimSpace(a.Settings.WorkspaceGatewayURL)
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return ""
	}
	if u.Port() != "" {
		return u.Host
	}
	if u.Scheme == "https" {
		return net.JoinHostPort(u.Hostname(), "443")
	}
	return net.JoinHostPort(u.Hostname(), "80")
}

// seatNetGateway reports whether the seat's local gateway answers. A node
// without a workspace gateway has nothing to check.
func (a *App) seatNetGateway(ctx context.Context) bool {
	addr := a.seatNetGatewayAddr()
	if addr == "" {
		return true
	}
	s := &a.seatNet
	s.mu.Lock()
	fresh := !s.gwOK.IsZero() && time.Since(s.gwOK) < seatNetGatewayTTL
	s.mu.Unlock()
	if fresh {
		return true
	}
	if !seatNetDial(ctx, addr) {
		return false
	}
	s.mu.Lock()
	s.gwOK = time.Now()
	s.mu.Unlock()
	return true
}

// seatNetUpstream is "ok" or "upstream_unreachable" ("" when the node has no
// workspace gateway, so there is nothing a seat would call).
func (a *App) seatNetUpstream(ctx context.Context) string {
	if a.seatNetGatewayAddr() == "" {
		return ""
	}
	s := &a.seatNet
	s.mu.Lock()
	if s.upState != "" && time.Since(s.upAt) < seatNetUpstreamTTL {
		st := s.upState
		s.mu.Unlock()
		return st
	}
	s.mu.Unlock()
	st := "ok"
	if !seatNetDial(ctx, SeatNetUpstreamAddr) {
		st = "upstream_unreachable"
		a.logf("instance: seat network self-check: upstream %s unreachable", SeatNetUpstreamAddr)
	}
	s.mu.Lock()
	s.upAt, s.upState = time.Now(), st
	s.mu.Unlock()
	return st
}
