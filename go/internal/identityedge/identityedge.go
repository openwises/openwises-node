// Package identityedge ports the website identity edge of the Python
// implementation (identity_live_entry.py, tenant_cookie_boundary.py,
// migration_origin_boundary.py) at main a23e646:
//
//   - AdminBoundary: the administrator plane only serves an explicit
//     allow-list of paths (including the admin application's own
//     GET /color-mode.js route, 91bcfe1/4d92e27); any other GET/HEAD is
//     a 302 to /admin, a browser form POST the portal's humane page
//     (AdminOptions.Refused), anything else a plain 403 "Administrator
//     operation is not connected".
//   - CustomerBoundary: the customer plane refuses /admin* and /setup
//     with a pointer to the independent administrator entry.
//   - CookieBoundary: the __Host- session cookie boundary. Only the
//     secure cookie name is accepted from the browser; it is presented
//     to the inner application under the legacy name, and legacy
//     Set-Cookie responses are rewritten to the secure name. A Host
//     that does not match the pinned origin is a 421.
//   - MigrationBoundary: the browser/protocol authority split. Machine
//     protocol paths are pinned to the protocol authority; the legacy
//     host only redirects a fixed set of browser pages to the browser
//     origin and refuses everything else.
//
// Bodies and status codes mirror the Python sources byte for byte.
package identityedge

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

// Handler is an HTTP handler that reports a failure to its boundary,
// mirroring how the Python callables raise through their WSGI boundary.
type Handler func(w http.ResponseWriter, r *http.Request) error

// ErrUnavailable mirrors a RuntimeError escaping the Python admin
// portal: the boundary answers 503 "Customer business channel
// unavailable".
var ErrUnavailable = errors.New("identityedge: runtime unavailable")

func plain(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "text/plain")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(body))
}

// ---------------------------------------------------------------------
// Admin boundary
// ---------------------------------------------------------------------

var adminAllowed = func() map[string]bool {
	allowed := map[string]bool{}
	for _, p := range []string{
		"/account/login", "/account/forgot", "/account/reset", "/account/invite",
		"/account/security", "/account/password", "/account/profile", "/account/logout", "/account/passkey/remove",
		"/account/oauth/unlink",
		"/admin/settings/auth", "/admin/settings/auth/test",
		"/admin/settings/customer-auth", "/admin/settings/service-fee", "/admin/settings/payram",
		"/admin/business", "/admin/business/bindings", "/admin/directory", "/admin/affiliates",
		"/admin/payouts", "/admin/payouts/mark-paid", "/admin/payouts/queue", "/admin/payouts/mark-paid-many",
		"/admin/payouts/seats", "/admin/payouts/retry-action", "/admin/payouts/set-fee", "/admin/payouts/resolve-partial",
		"/admin/payouts/export.csv", "/admin/payouts/refund", "/admin/payouts/reports", "/admin/payouts/reports.csv",
		"/admin/messages", "/admin/messages/thread",
		"/admin/messages/send", "/admin/messages/read",
		"/admin/node-alerts", "/admin/node-alerts/ack", "/admin/free-review", "/admin/free-review/decide",
		"/admin/api-access", "/admin/api-access/set",
		"/admin/users", "/admin/users/set-status", "/admin/users/detail", "/admin/users/set-roles", "/admin/users/send-reset", "/admin/nodes/detail", "/admin/nodes/check-update", "/admin/nodes/label", "/admin/nodes/location", "/admin/nodes/sales", "/admin/nodes/bulk", "/admin/nodes/plan-draft", "/admin/nodes/release-hold", "/admin/nodes/seat-override", "/admin/nodes/renew-license", "/admin/nodes/policy", "/admin/seat-issues", "/admin/relays", "/admin/relays/settings", "/admin/nodes/set-listed", "/admin/nodes/move-hostname", "/admin/nodes/suspend", "/admin/nodes/resume", "/admin/nodes/retire-hostname", "/admin/nodes/deregister", "/admin/nodes/rotate-sso", "/admin/nodes/cleanup", "/admin/payouts/export", "/admin/software-payments/export", "/admin/seats", "/admin/seats/cancel", "/admin/seats/end-now", "/admin/seats/ws-quota", "/admin/seats/archive", "/admin/seats/export",
		"/admin", "/admin/nodes",
		// 2026-11-27 route walk (portal admin_allowlist_walk_test.go): routes
		// the admin Portal served that were never allowed here. -15r step-up
		// and remembered devices, -15s relay new/detail/action, -14b bans,
		// payouts PIN reset and cancel-request.
		"/admin/step-up", "/account/security/devices",
		"/admin/relays/new", "/admin/relays/detail", "/admin/relays/action",
		"/admin/users/ban", "/admin/sharers", "/admin/sharers/violation", "/admin/bans/reviews", "/admin/bans/reviews/decide",
		"/admin/payouts/pin-reset", "/admin/payouts/cancel-request",
		"/admin/node-tasks", "/admin/node-tasks/action",
		"/admin/nodes/transfer", "/admin/nodes/message-owners", "/admin/settings/node-transfer",
		"/admin/feedback", "/admin/feedback/ticket", "/admin/feedback/file",
		"/admin/feedback/triage", "/admin/feedback/draft", "/admin/feedback/publish", "/admin/feedback/sync", "/admin/feedback/retry",
		"/admin/finance", "/admin/affiliates/manage",
		"/admin/software-payments", "/admin/software-payments/order", "/admin/software-payments/action",
		"/admin/desktop-downloads", "/admin/desktop-downloads/baseline", "/admin/desktop-installs", "/admin/manual-seats", "/admin/manual-seats/grant", "/admin/manual-seats/extend", "/admin/manual-seats/revoke", "/admin/manual-seats/move", "/admin/seats/reassign", "/admin/seats/move", "/admin/nodes/plans", "/admin/nodes/plans/save", "/admin/nodes/plans/archive",
		"/admin/manual-seats/draft", "/admin/manual-seats/lookup", "/admin/manual-seats.js",
		"/admin/forum/boards", "/admin/forum/users",
		"/admin/directory/promotions", "/admin/directory/promotions/save",
		// Admin overhaul B1: users, roles, notes, audit, search.
		"/admin/users/end-sessions", "/admin/users/set-feature", "/admin/users/delete", "/admin/users/act", "/admin/users/view-as", "/admin/users/view-as/blocked", "/admin/users/resend-verify", "/admin/users/export", "/admin/users/export.csv",
		"/admin/me", "/admin/admins", "/admin/admins/set-group", "/admin/admins/save-group",
		// -17 administrator accounts: invites, disable / enable.
		"/admin/admins/invite", "/admin/admins/revoke-invite", "/admin/admins/disable", "/admin/admins/enable",
		"/admin/notes/add", "/admin/notes/delete", "/admin/audit", "/admin/search", "/admin/ui.js",
		"/admin/directory/placeholders", "/account/turnstile-help.js",
		"/account.js", "/account/settings-help.js", "/color-mode.js",
		"/site-tokens.css", "/site-components.css", "/page-cards.css", "/color-mode.css", "/site-chrome.js", "/favicon.ico", "/fonts/noto-sans-thai-subset.woff2",
	} {
		allowed[p] = true
	}
	for _, kind := range []string{"register", "login"} {
		for _, step := range []string{"begin", "complete"} {
			allowed["/api/passkey/"+kind+"/"+step] = true
		}
	}
	for _, provider := range []string{"google", "github"} {
		allowed["/account/oauth/"+provider] = true
		allowed["/account/oauth/"+provider+"/callback"] = true
	}
	return allowed
}()

// AdminAllowedPath reports whether the administrator boundary serves
// the path at all.
func AdminAllowedPath(path string) bool { return adminAllowed[path] }

// AdminBoundary wraps the administrator portal with the allow-list.
func AdminBoundary(next Handler) http.Handler {
	return AdminBoundaryWith(next, AdminOptions{})
}

// AdminBoundaryWithForumSSO adds only the four exact first-party Forum routes
// when the independent administrator client was explicitly enabled. The normal
// administrator allow-list and default-off behavior stay unchanged.
func AdminBoundaryWithForumSSO(next Handler, enabled bool) http.Handler {
	return AdminBoundaryWith(next, AdminOptions{ForumSSO: enabled})
}

// AdminOptions configures AdminBoundaryWith.
type AdminOptions struct {
	// ForumSSO serves the four exact first-party Forum routes.
	ForumSSO bool
	// Refused, when set, answers a refused browser page request that is
	// not a GET/HEAD (those keep the 302 to /admin) and not a protocol
	// path. The administrator portal renders it inside its shell for a
	// signed-in administrator and writes WriteAdminRefusal otherwise.
	Refused http.Handler
}

// AdminBoundaryWith is AdminBoundary with options.
func AdminBoundaryWith(next Handler, opt AdminOptions) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		forumPath := false
		if opt.ForumSSO {
			switch r.URL.Path {
			case "/oauth/forum/authorize", "/oauth/forum/token", "/oauth/forum/identity", "/oauth/forum/revoke":
				forumPath = true
			}
		}
		if !AdminAllowedPath(r.URL.Path) && !forumPath {
			// 2026-11-27: a browser GET of any other path (e.g. /admin/)
			// lands on the console (302 /admin, empty body) instead of a
			// bare text page; a browser form POST gets the portal's
			// humane page when a Refused handler is set; everything else
			// stays a plain 403.
			if adminBrowserGet(r) {
				w.Header().Set("Cache-Control", "no-store")
				w.Header().Set("Location", "/admin")
				w.WriteHeader(http.StatusFound)
				return
			}
			if opt.Refused != nil && adminBrowserPage(r) {
				opt.Refused.ServeHTTP(w, r)
				return
			}
			WriteAdminRefusal(w)
			return
		}
		if err := next(w, r); err != nil {
			if errors.Is(err, ErrUnavailable) {
				plain(w, http.StatusServiceUnavailable, "Customer business channel unavailable")
				return
			}
			plain(w, http.StatusInternalServerError, "Internal Server Error")
		}
	})
}

// WriteAdminRefusal is the boundary's plain 403 for a path it does not
// serve (protocol, non-browser and signed-out requests).
func WriteAdminRefusal(w http.ResponseWriter) {
	plain(w, http.StatusForbidden, "Administrator operation is not connected")
}

// adminProtocolPath: machine protocol paths never get a browser page.
func adminProtocolPath(path string) bool {
	for _, prefix := range []string{"/oauth/", "/api/", "/instance/", "/instances/"} {
		if strings.HasPrefix(path, prefix) {
			return true
		}
	}
	return false
}

// adminBrowserGet: a page request a browser makes (GET/HEAD, not a
// protocol path: /oauth/*, /api/*, /instance*/). Those keep the 403.
func adminBrowserGet(r *http.Request) bool {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}
	return !adminProtocolPath(r.URL.Path)
}

// adminBrowserPage: a browser navigation (a form submit) that expects an
// HTML page, on a non-protocol path.
func adminBrowserPage(r *http.Request) bool {
	if adminProtocolPath(r.URL.Path) {
		return false
	}
	return r.Header.Get("Sec-Fetch-Mode") == "navigate" || r.Header.Get("Sec-Fetch-Dest") == "document" ||
		strings.Contains(r.Header.Get("Accept"), "text/html")
}

// CustomerBoundary refuses administrator paths on the customer plane.
func CustomerBoundary(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/admin") || r.URL.Path == "/setup" {
			plain(w, http.StatusForbidden, "Use the independent administrator entry")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// ---------------------------------------------------------------------
// Configured origin
// ---------------------------------------------------------------------

// ConfiguredOrigin validates an identity origin exactly like
// identity_live_entry.configured_origin: an HTTPS origin without
// credentials, path, query, fragment or a nonstandard port. The
// default depends on the plane.
func ConfiguredOrigin(value, plane string) (string, error) {
	if value == "" {
		if plane == "admin" {
			value = "https://dash.openwises.com"
		} else {
			value = "https://openwises.com"
		}
	}
	u, err := url.Parse(value)
	if err != nil {
		return "", fmt.Errorf("identity origin must be an HTTPS origin without credentials, path or nonstandard port")
	}
	port := u.Port()
	if u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
		(u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" ||
		(port != "" && port != "443") {
		return "", fmt.Errorf("identity origin must be an HTTPS origin without credentials, path or nonstandard port")
	}
	return "https://" + strings.ToLower(u.Hostname()), nil
}

// ---------------------------------------------------------------------
// Cookie boundary (__Host- session)
// ---------------------------------------------------------------------

const (
	legacyCookieName = "openwises_session"
	secureCookieName = "__Host-openwises_session"
)

var (
	hostNamePattern = regexp.MustCompile(`^[a-z0-9.-]+$`)
	legacyNamePat   = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
	secureNamePat   = regexp.MustCompile(`^__Host-[A-Za-z0-9_-]+$`)
	sessionValuePat = regexp.MustCompile(`^[A-Za-z0-9_-]{16,256}$`)
)

// CookieBoundary validates its configuration like the Python
// cookie_boundary: a fixed HTTPS origin whose authority is exactly
// the hostname.
func CookieBoundary(next http.Handler, origin string) (http.Handler, error) {
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "https" || u.Host != u.Hostname() ||
		u.Path != "" || u.RawQuery != "" || u.Fragment != "" ||
		!hostNamePattern.MatchString(u.Hostname()) ||
		!legacyNamePat.MatchString(legacyCookieName) ||
		!secureNamePat.MatchString(secureCookieName) {
		return nil, fmt.Errorf("fixed HTTPS cookie boundary required")
	}
	return &cookieBoundary{next: next, host: u.Hostname()}, nil
}

type cookieBoundary struct {
	next http.Handler
	host string
}

func (b *cookieBoundary) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Host != b.host {
		plain(w, http.StatusMisdirectedRequest, "Invalid authority")
		return
	}
	raw := r.Header.Get("Cookie")
	if len(raw) > 8192 {
		plain(w, http.StatusBadRequest, "Invalid cookies")
		return
	}
	var kept []string
	var sessions []string
	for _, pair := range strings.Split(raw, ";") {
		pair = strings.TrimSpace(pair)
		name, value, found := strings.Cut(pair, "=")
		if !found {
			continue
		}
		switch name {
		case secureCookieName:
			sessions = append(sessions, value)
		case legacyCookieName:
			// Domain-injected legacy session cookies are never
			// accepted in this mode.
		default:
			kept = append(kept, pair)
		}
	}
	if len(sessions) == 1 && sessionValuePat.MatchString(sessions[0]) {
		kept = append(kept, legacyCookieName+"="+sessions[0])
	}
	r2 := r.Clone(r.Context())
	r2.Header = r.Header.Clone()
	if len(kept) == 0 {
		r2.Header.Del("Cookie")
	} else {
		r2.Header.Set("Cookie", strings.Join(kept, "; "))
	}
	b.next.ServeHTTP(&cookieRewriteWriter{ResponseWriter: w}, r2)
}

// cookieRewriteWriter rewrites legacy session Set-Cookie headers to
// the secure __Host- name when the response is committed.
type cookieRewriteWriter struct {
	http.ResponseWriter
	done bool
}

func (w *cookieRewriteWriter) WriteHeader(status int) {
	if !w.done {
		w.done = true
		h := w.Header()
		if values, ok := h["Set-Cookie"]; ok {
			out := make([]string, 0, len(values))
			for _, v := range values {
				out = append(out, rewriteSetCookie(v))
			}
			h["Set-Cookie"] = out
		}
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *cookieRewriteWriter) Write(p []byte) (int, error) {
	if !w.done {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(p)
}

func rewriteSetCookie(value string) string {
	c, err := http.ParseSetCookie(value)
	if err != nil || c.Name != legacyCookieName {
		return value
	}
	sameSite := c.SameSite
	if sameSite == 0 {
		sameSite = http.SameSiteLaxMode
	}
	parts := []string{secureCookieName + "=" + c.Value}
	if !c.Expires.IsZero() {
		parts = append(parts, "expires="+c.Expires.UTC().Format(http.TimeFormat))
	}
	if c.MaxAge != 0 {
		parts = append(parts, fmt.Sprintf("Max-Age=%d", c.MaxAge))
	}
	parts = append(parts, "Path=/", "HttpOnly", "Secure")
	switch sameSite {
	case http.SameSiteStrictMode:
		parts = append(parts, "SameSite=Strict")
	case http.SameSiteNoneMode:
		parts = append(parts, "SameSite=None")
	default:
		parts = append(parts, "SameSite=Lax")
	}
	return strings.Join(parts, "; ")
}

// ---------------------------------------------------------------------
// Migration boundary (browser vs protocol authority)
// ---------------------------------------------------------------------

var machinePaths = func() map[string]bool {
	out := map[string]bool{}
	for _, x := range []string{"metadata", "enroll", "token", "heartbeat", "network-report", "connector", "authorization-result", "offers", "orders"} {
		out["/instance/v1/"+x] = true
	}
	return out
}()

var ownerPaths = map[string]string{
	"/instances/v1/onboarding/authorize": "request_id",
	"/instances/v1/onboarding/network":   "instance_id",
}

var referralCodePat = regexp.MustCompile(`^[A-Za-z0-9]{8}$`)

// MigrationBoundary ports migration_origin_boundary.migration_boundary.
// When both origins coincide it reduces to the browser cookie boundary.
func MigrationBoundary(next http.Handler, browserOrigin, protocolOrigin string) (http.Handler, error) {
	browser, err := CookieBoundary(next, browserOrigin)
	if err != nil {
		return nil, err
	}
	if browserOrigin == protocolOrigin {
		return browser, nil
	}
	legacy, err := CookieBoundary(next, protocolOrigin)
	if err != nil {
		return nil, err
	}
	bu, _ := url.Parse(browserOrigin)
	lu, _ := url.Parse(protocolOrigin)
	return &migrationBoundary{
		browser:       browser,
		legacy:        legacy,
		browserHost:   bu.Hostname(),
		legacyHost:    lu.Hostname(),
		browserOrigin: browserOrigin,
	}, nil
}

type migrationBoundary struct {
	browser       http.Handler
	legacy        http.Handler
	browserHost   string
	legacyHost    string
	browserOrigin string
}

func (b *migrationBoundary) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	host := r.Host
	path := r.URL.Path
	if host == b.browserHost {
		if machinePaths[path] {
			plain(w, http.StatusMisdirectedRequest, "Use the pinned protocol authority")
			return
		}
		b.browser.ServeHTTP(w, r)
		return
	}
	if host == b.legacyHost {
		if machinePaths[path] {
			b.legacy.ServeHTTP(w, r)
			return
		}
		get := r.Method == http.MethodGet || r.Method == http.MethodHead
		if get && (path == "/network" || path == "/network/") {
			redirect303(w, b.browserOrigin+"/network/"+langSuffix(r))
			return
		}
		if get && strings.HasPrefix(path, "/r/") {
			code := path[len("/r/"):]
			if referralCodePat.MatchString(code) {
				redirect303(w, b.browserOrigin+"/r/"+strings.ToUpper(code)+langSuffix(r))
				return
			}
		}
		if r.Method == http.MethodGet {
			if key, ok := ownerPaths[path]; ok {
				q := r.URL.Query()
				vals, present := q[key]
				// An optional ?lang=zh|en is carried over (issue: one
				// page language on the owner pages).
				forward := url.Values{key: vals}
				extra := 0
				if lang, ok := q["lang"]; ok {
					if len(lang) != 1 || (lang[0] != "en" && lang[0] != "zh") {
						plain(w, http.StatusBadRequest, "Invalid confirmation request")
						return
					}
					forward["lang"] = lang
					extra = 1
				}
				if len(q) != 1+extra || !present || len(vals) != 1 || !canonicalUUID(vals[0]) {
					plain(w, http.StatusBadRequest, "Invalid confirmation request")
					return
				}
				redirect303(w, b.browserOrigin+path+"?"+forward.Encode())
				return
			}
		}
		if get && (path == "/account/login" || path == "/account/forgot" || path == "/account/register") {
			redirect303(w, b.browserOrigin+path)
			return
		}
		plain(w, http.StatusForbidden, "Use the current customer identity entry")
		return
	}
	plain(w, http.StatusMisdirectedRequest, "Invalid authority")
}

func redirect303(w http.ResponseWriter, location string) {
	w.Header().Set("Content-Type", "text/plain")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Location", location)
	w.WriteHeader(http.StatusSeeOther)
}

func langSuffix(r *http.Request) string {
	lang := r.URL.Query()["lang"]
	if len(lang) == 1 && (lang[0] == "en" || lang[0] == "zh") {
		return "?" + url.Values{"lang": lang}.Encode()
	}
	return ""
}

// canonicalUUID mirrors str(uuid.UUID(v)) == v: lowercase canonical
// 8-4-4-4-12 hexadecimal form.
func canonicalUUID(v string) bool {
	if len(v) != 36 {
		return false
	}
	for i, c := range v {
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
				return false
			}
		}
	}
	return true
}

// AdminAllowedPaths lists every path the administrator boundary serves
// (the RBAC route table test requires a module for each /admin path).
func AdminAllowedPaths() []string {
	out := make([]string, 0, len(adminAllowed))
	for p := range adminAllowed {
		out = append(out, p)
	}
	return out
}
