// Package nodeapi serves a node's public OpenAI-compatible API on the node's
// own hostname (https://<node-hostname>/v1), so buyers of the node's seats
// use one address for the portal and the API.
//
// A node has one tunnel origin: the instance web. The instance web hands
// every /v1/* and /v1beta/* request to the node's local content-moderation
// proxy (cmd/modproxy, PLATFORM_API_PROXY_URL), which authenticates the key
// against this instance's platform DB, applies the model scope, moderation,
// the in-flight cap and metering, and forwards to the gateway, exactly as on
// a hosted node (where the tunnel reaches the moderation proxy directly).
//
// This hop adds no policy of its own. It only:
//   - refuses paths that are not plain, normalized API paths (encoded
//     slashes or backslashes, dot segments, empty segments, NUL/control
//     bytes), so the proxy and the gateway never see a path that could be
//     resolved to something other than what was checked;
//   - forwards only the public API prefixes of the moderation proxy, and
//     answers anything else under /v1 with the proxy's own 404;
//   - caps request bodies at the proxy's 64 MiB public-API limit;
//   - streams responses unbuffered (SSE), with no overall deadline (a long
//     LLM stream may run for many minutes; the proxy's own upstream limits
//     apply), and cancels upstream when the client goes away;
//   - passes the client identity the tunnel set (Cf-Connecting-Ip and
//     friends) only from a loopback peer, and never forwards a client-sent
//     X-*-Client-Ip header (X-Platform-Client-Ip, X-OpenWises-Client-Ip and
//     the legacy spelling): those are set only by trusted front proxies.
package nodeapi

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"bytes"
	"encoding/json"
	"io"
	"openwises/platform/internal/apiregion"
	"openwises/platform/internal/modproxy"
	"os"
)

// MaxBody is the public-API request body cap (the moderation proxy's).
const MaxBody = modproxy.MaxAPIBody

// ResponseHeaderTimeout bounds the wait for the proxy's response headers.
// It matches the moderation proxy's own upstream timeout (600 s); once
// headers arrive, a streamed body has no deadline.
const ResponseHeaderTimeout = 600 * time.Second

// ErrUpstream is returned for an unusable PLATFORM_API_PROXY_URL.
var ErrUpstream = errors.New("PLATFORM_API_PROXY_URL must be http://<loopback or private IP>:<port> (the node's moderation proxy)")

// ParseUpstream validates the moderation proxy address: plain http to an IP
// literal on this machine or its private bridge (loopback, or a private
// address such as the docker bridge 172.17.0.1), with an explicit port and
// nothing else. A public or named host is refused, so the API hop can never
// leave the node.
func ParseUpstream(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme != "http" || u.Opaque != "" || u.User != nil || u.RawQuery != "" ||
		u.ForceQuery || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return nil, ErrUpstream
	}
	addr, err := netip.ParseAddr(u.Hostname())
	if err != nil || addr.Zone() != "" || !(addr.IsLoopback() || addr.IsPrivate()) {
		return nil, ErrUpstream
	}
	if p := u.Port(); p == "" || p == "0" {
		return nil, ErrUpstream
	}
	return &url.URL{Scheme: "http", Host: u.Host}, nil
}

// IsAPIPath reports whether a request path belongs to the API namespace
// (relayed or refused here, never served by the instance web pages).
func IsAPIPath(p string) bool {
	return p == "/v1" || p == "/v1beta" || strings.HasPrefix(p, "/v1/") || strings.HasPrefix(p, "/v1beta/")
}

func publicPrefix(p string) bool {
	for _, pre := range modproxy.PublicPrefixes {
		if strings.HasPrefix(p, pre) {
			return true
		}
	}
	return false
}

// rawPath is the path of the request target as the client sent it.
func rawPath(r *http.Request) string {
	t := r.RequestURI
	if t == "" || !strings.HasPrefix(t, "/") {
		return r.URL.EscapedPath()
	}
	p, _, _ := strings.Cut(t, "?")
	return p
}

// CleanPath reports whether raw is a plain, normalized absolute path (the
// moderation proxy's own check, modproxy.CleanPath).
func CleanPath(raw string) bool { return modproxy.CleanPath(raw) }

func trustedPeer(r *http.Request) bool {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	return err == nil && ap.Addr().Unmap().IsLoopback()
}

// clientIdentityHeader reports a client identity header (X-*-Client-Ip,
// canonical form), never taken from the client: the node's components
// derive the client from the tunnel's own headers.
func clientIdentityHeader(canonical string) bool {
	return strings.HasPrefix(canonical, "X-") && strings.HasSuffix(canonical, "-Client-Ip")
}

// tunnelHeaders are set by the tunnel (cloudflared); kept only when the
// peer is the local tunnel connector.
var tunnelHeaders = []string{"Cf-Connecting-Ip", "Cf-Connecting-Ipv6", "Cf-Ipcountry", "Cf-Visitor", "Cf-Ray",
	"Cf-Worker", "Cdn-Loop", "True-Client-Ip"}

func writeError(w http.ResponseWriter, status int, msg, typ string) {
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Strict-Transport-Security", "max-age=31536000")
	w.WriteHeader(status)
	_, _ = fmt.Fprintf(w, `{"error":{"message":%q,"type":%q}}`, msg, typ)
}

// Relay routes the API namespace to the moderation proxy and everything
// else to Next.
type Relay struct {
	Next http.Handler
	// Limit is the request body cap (MaxBody; tests lower it).
	Limit int64
	proxy *httputil.ReverseProxy
	logf  func(string, ...any)
	// Region is the Claude country policy (apiregion).
	Region apiregion.Policy
}

// NewTransport is the hop's upstream transport: no environment proxy, raw
// bytes relayed (no transparent decompression), 10 s connect, headers
// within ResponseHeaderTimeout, then no deadline.
func NewTransport() *http.Transport {
	return &http.Transport{
		Proxy:                 nil,
		DialContext:           (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		DisableCompression:    true,
		ResponseHeaderTimeout: ResponseHeaderTimeout,
		MaxIdleConnsPerHost:   64,
		IdleConnTimeout:       90 * time.Second,
	}
}

// New builds the relay to upstream (from ParseUpstream). transport nil
// uses NewTransport(); logf nil is silent.
func New(upstream *url.URL, next http.Handler, transport http.RoundTripper, logf func(string, ...any)) *Relay {
	if transport == nil {
		transport = NewTransport()
	}
	if logf == nil {
		logf = func(string, ...any) {}
	}
	target := &url.URL{Scheme: upstream.Scheme, Host: upstream.Host}
	rp := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			// Rewrite has already dropped Forwarded / X-Forwarded-* and the
			// hop-by-hop headers; the moderation proxy drops the rest.
			pr.SetURL(target)
			pr.Out.Host = pr.In.Host
			for h := range pr.Out.Header {
				if clientIdentityHeader(http.CanonicalHeaderKey(h)) {
					delete(pr.Out.Header, h)
				}
			}
			if !trustedPeer(pr.In) {
				for _, h := range tunnelHeaders {
					pr.Out.Header.Del(h)
				}
			}
		},
		Transport:     transport,
		FlushInterval: -1, // every write is flushed: SSE / chunked streams pass through as produced
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			var tooBig *http.MaxBytesError
			switch {
			case errors.As(err, &tooBig):
				writeError(w, http.StatusRequestEntityTooLarge, "request body too large", "invalid_request_error")
			case r.Context().Err() != nil:
				// the client went away; nothing to answer
			default:
				logf("nodeapi: moderation proxy unreachable: %v", err)
				writeError(w, http.StatusServiceUnavailable, "The API service is temporarily unavailable.", "service_unavailable")
			}
		},
	}
	return &Relay{Next: next, Limit: MaxBody, proxy: rp, logf: logf, Region: apiregion.FromEnv(os.Getenv)}
}

// claudeRequest reports a request for a Claude model: the Anthropic
// Messages API, or a body whose "model" starts with claude. The body is
// read (bounded by the relay limit) and put back unchanged.
func claudeRequest(r *http.Request, limit int64) bool {
	if strings.Contains(r.URL.Path, "/messages") {
		return true
	}
	if r.Body == nil || r.Body == http.NoBody {
		return false
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
	r.Body = io.NopCloser(bytes.NewReader(raw))
	if err != nil {
		return false
	}
	var v struct {
		Model string `json:"model"`
	}
	_ = json.Unmarshal(raw, &v)
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(v.Model)), "claude")
}

func (h *Relay) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !IsAPIPath(r.URL.Path) {
		h.Next.ServeHTTP(w, r)
		return
	}
	raw := rawPath(r)
	if !CleanPath(raw) {
		writeError(w, http.StatusBadRequest, "invalid request path", "invalid_request_error")
		return
	}
	if !publicPrefix(r.URL.Path) {
		writeError(w, http.StatusNotFound, "not found", "not_found")
		return
	}
	if r.ContentLength > h.Limit {
		writeError(w, http.StatusRequestEntityTooLarge, "request body too large", "invalid_request_error")
		return
	}
	if r.Body != nil && r.Body != http.NoBody {
		r.Body = http.MaxBytesReader(w, r.Body, h.Limit)
	}
	// Claude only where Anthropic supports it (owner 2026-11-14); the
	// country is the tunnel's own CF-IPCountry header.
	if trustedPeer(r) && !h.Region.Allowed(r.Header.Get("Cf-Ipcountry")) && claudeRequest(r, h.Limit) {
		writeError(w, http.StatusUnavailableForLegalReasons, apiregion.Refusal(false)+" / "+apiregion.Refusal(true), "permission_error")
		return
	}
	h.proxy.ServeHTTP(w, r)
}
