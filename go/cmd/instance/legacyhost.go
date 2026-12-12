package main

// Node hostname move (owner 2026-11-13: node hostnames start with ows).
// After the centre moves a node from n<cc><hex> to ows<hex>, the old name
// keeps routing to this node for at least one release; requests that still
// arrive on it are redirected to the node's current public origin
// (PLATFORM_BASE_URL), so links in mails, desktop apps and workspaces keep
// working. Nothing is redirected while the node itself still has a
// pre-rename name, and the proof/visitor-health paths (outer handler) are
// answered on either name.

import (
	"net"
	"net/http"
	"net/url"
	"strings"

	"openwises/platform/internal/nodeconnectivity"
)

type legacyHostRedirect struct {
	next   http.Handler
	origin string // scheme://host of the current public origin
	zone   string
}

// newLegacyHostRedirect wraps next when baseURL names an ows<hex> node
// hostname; otherwise it returns next unchanged.
func newLegacyHostRedirect(next http.Handler, baseURL string) http.Handler {
	u, err := url.Parse(baseURL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return next
	}
	host := u.Hostname()
	zone := host[strings.Index(host, ".")+1:]
	if !strings.HasPrefix(host, "ows") || !connectivity.ValidHostname(host, zone) {
		return next
	}
	return &legacyHostRedirect{next: next, origin: u.Scheme + "://" + u.Host, zone: zone}
}

func (h *legacyHostRedirect) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	host := r.Host
	if hh, _, err := net.SplitHostPort(host); err == nil {
		host = hh
	}
	host = strings.ToLower(host)
	if !connectivity.IsLegacyHostname(host, h.zone) {
		h.next.ServeHTTP(w, r)
		return
	}
	status := http.StatusMovedPermanently
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		status = http.StatusPermanentRedirect // keep the method and body
	}
	w.Header().Set("Cache-Control", "no-store")
	target := h.origin + r.URL.RequestURI()
	// The language cookie belongs to the old name; carry it once as ?lang=.
	if c, err := r.Cookie("lang"); err == nil && (c.Value == "zh" || c.Value == "en") && !r.URL.Query().Has("lang") {
		u := *r.URL
		q := u.Query()
		q.Set("lang", c.Value)
		u.RawQuery = q.Encode()
		target = h.origin + u.RequestURI()
	}
	http.Redirect(w, r, target, status)
}
