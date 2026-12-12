package liveentry

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"

	"openwises/platform/internal/hubroutes"
	"openwises/platform/internal/identity"
	"openwises/platform/internal/seatcheckout"
)

// runtime_wrap.go composes the round-7 hub HTTP route layer around
// the customer portal fallback, mirroring instance_live_entry's
// chain: HandoffRoutes(OwnerPages(InstanceRuntime(portal))) — the
// migration/customer boundaries still wrap the composition outside,
// exactly as in Python.

// TrustedPeer ports instance_live_entry.trusted_peer: only the
// loopback reverse proxy may speak for a client, and the client
// identity it forwards must be a global address.
func TrustedPeer(r *http.Request) (string, error) {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	if host != "127.0.0.1" {
		return "", fmt.Errorf("%w: Loopback reverse proxy required", identity.ErrPermission)
	}
	addr, err := netip.ParseAddr(clientIPHeader(r.Header))
	if err != nil || !isGlobalAddr(addr) {
		return "", fmt.Errorf("%w: Trusted public client identity required", identity.ErrPermission)
	}
	return addr.String(), nil
}

// isGlobalAddr mirrors Python ipaddress.is_global for the peer
// check: a routable public address — not loopback, private,
// link-local, multicast, unspecified or shared (100.64.0.0/10).
func isGlobalAddr(addr netip.Addr) bool {
	if !addr.IsValid() || addr.IsLoopback() || addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() || addr.IsMulticast() || addr.IsUnspecified() {
		return false
	}
	if shared, _ := netip.ParsePrefix("100.64.0.0/10"); shared.Contains(addr) {
		return false
	}
	return addr.IsGlobalUnicast()
}

// WrapInstanceRuntime returns the hub route composition around
// fallback when the hub is assembled; otherwise fallback itself.
func (a *Assembly) WrapInstanceRuntime(fallback http.Handler) http.Handler {
	if a.Hub == nil {
		return fallback
	}
	shell, ok := fallback.(hubroutes.OwnerShell)
	if !ok {
		return fallback
	}
	h := a.Hub
	accounts := a.Accounts
	return &hubroutes.Runtime{
		Fallback:            fallback,
		Enabled:             true,
		Service:             h.Service,
		Registry:            h.Registry,
		RegisteredAuthority: h.RegisteredAuthority,
		Claims:              h.Claims,
		Recovery:            h.Recovery,
		Reports:             h.Reports,
		Broker:              h.Broker,
		Handoff:             h.Handoff,
		Offers:              true,
		// centre 87: a hand-assigned seat waiting for this node's new
		// plan activates as soon as the node publishes its offer.
		OffersAfter: func(instanceID string) {
			go func() { _, _ = accounts.SeatCheckout(nil).ActivatePendingManual(context.Background(), instanceID) }()
		},
		Install: h.NodeInstall,
		Orders: &seatcheckout.Channel{
			CheckoutURL: accounts.Origin + seatcheckout.PagePath,
			Available:   func() bool { return seatcheckout.KeyAvailable(accounts.Root) },
			// #39 phase C: buyer cancels -> Stripe cancel_at_period_end,
			// off the request path (the worker pass retries failures).
			After: func() {
				go func() { _, _ = accounts.SeatCheckout(nil).ProcessActions(context.Background()) }()
			},
		},
		NodeConfig: h.NodeConfig,
		Peer:       TrustedPeer,
		OwnerHandle: func(r *http.Request) string {
			if c, err := r.Cookie(accounts.CookieName); err == nil {
				return c.Value
			}
			return ""
		},
		Shell: shell,
	}
}

var _ = errors.New

// clientIPHeader reads the reverse proxy's client-address header. nginx
// sets X-OpenWises-Client-Ip (before the host rename it set the legacy
// the pre-rename X-...-Client-Ip header; both are read for one release). nginx overwrites
// only the header it sets and passes the other one through from the
// client, so when both are present they must agree; a disagreement is
// treated as no header at all.
func clientIPHeader(h http.Header) string {
	cur, legacy := h.Get("X-OpenWises-Client-Ip"), h.Get("X-Wisespi-Client-Ip")
	if cur != "" && legacy != "" && cur != legacy {
		return ""
	}
	if cur != "" {
		return cur
	}
	return legacy
}
