package instanceweb

// Desktop area (desk): the Go port of desktop_pairing_routes.install(app)
// (desktop_pairing.py, desktop_pairing_factory.py, desktop_pairing_routes.py,
// identity-package desktop_http.py, desktop_management_routes.py,
// desktop_resources.py), desktop_profile.download_filename, POST
// /portal/desktop/config and the /portal pending-pairing resume
// (resume_response, wired as App.DesktopResume).
//
// The protocol core (DPoP verifier, nonces, grant store, PKCE, origins) is
// internal/identity; this file is the runtime adapter around it, exactly
// like the Python factory around its identity package.
//
// Seams (see desk_resources.go): the loopback moderation listener
// ("modproxy", owner: gateway agent) is an http.RoundTripper whose default
// is a real loopback transport, and gateway.usage(strict=True) is
// DeskGatewayUsage, unwired by default (= gateway unavailable, which the
// Python backend reports as {"available": false}).

import (
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"syscall"

	"openwises/platform/internal/nodeidentity"
)

// deskDeps holds the desk area's App dependencies (the brief keeps app.go
// closed to area edits). Look them up with a.desk().
type deskDeps struct {
	gateway   DeskGatewayUsage  // nil: unwired (gateway unavailable)
	modproxy  http.RoundTripper // loopback moderation listener transport
	newID     func() string     // device IDs (nil: uuid4 via crypto/rand)
	nonceRand io.Reader         // DPoP nonce entropy (nil: crypto/rand)
}

var (
	deskMu  sync.Mutex
	deskReg = map[*App]*deskDeps{}
)

func (a *App) desk() *deskDeps {
	deskMu.Lock()
	defer deskMu.Unlock()
	d := deskReg[a]
	if d == nil {
		d = &deskDeps{modproxy: deskLoopbackTransport()}
		deskReg[a] = d
	}
	return d
}

// SetDeskGatewayUsage wires gateway.usage(key_id, strict=True) for
// /desktop/v1/usage (owner: gateway agent).
func SetDeskGatewayUsage(a *App, g DeskGatewayUsage) { a.desk().gateway = g }

// SetDeskModproxy replaces the transport used to reach the loopback
// moderation listener (owner: gateway agent).
func SetDeskModproxy(a *App, rt http.RoundTripper) { a.desk().modproxy = rt }

func init() {
	native := func(op string) func(a *App, w http.ResponseWriter, r *http.Request, p map[string]string) (*response, error) {
		return func(a *App, _ http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
			return a.deskNative(r, op)
		}
	}
	resource := func(op string) func(a *App, w http.ResponseWriter, r *http.Request, p map[string]string) (*response, error) {
		return func(a *App, w http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
			return a.deskResource(w, r, op)
		}
	}
	// Registration order follows install(): management routes, the native
	// pairing router, the resources router, then the browser consent pair.
	registerRoutes(
		route{methods("POST"), exact("/portal/desktop/config"), (*App).deskConfig},
		route{methods("GET"), exact("/portal/desktop/devices"), (*App).deskOwnDevices},
		route{methods("POST"), pattern("/portal/desktop/devices/{device_id}/revoke"), (*App).deskOwnRevoke},
		route{methods("GET"), exact("/admin/settings/desktop"), (*App).deskAdminDevices},
		route{methods("POST"), exact("/admin/settings/desktop/policy"), (*App).deskAdminPolicy},
		route{methods("POST"), pattern("/admin/settings/desktop/devices/{device_id}/revoke"), (*App).deskAdminRevoke},
		route{methods("GET"), exact("/desktop/v1/metadata"), (*App).deskMetadata},
		route{methods("POST"), exact(deskNativePaths["token"]), native("token")},
		route{methods("GET"), exact(deskNativePaths["status"]), native("status")},
		route{methods("POST"), exact(deskNativePaths["revoke"]), native("revoke")},
		route{methods("GET"), exact(deskResourcePaths["models"]), resource("models")},
		route{methods("POST"), exact(deskResourcePaths["chat"]), resource("chat")},
		route{methods("GET"), exact(deskResourcePaths["usage"]), resource("usage")},
		route{methods("GET"), exact("/portal/desktop/authorize"), (*App).deskAuthorizeGet},
		route{methods("POST"), exact("/portal/desktop/authorize"), (*App).deskAuthorizePost},
	)
	appInits = append(appInits, func(a *App) { a.DesktopResume = a.deskResume })
}

// ---------- feature gates (desktop_pairing.enabled, desktop_resources.enabled) ----------

func (a *App) deskEnv(k string) string {
	if a.Settings.Env == nil {
		return os.Getenv(k)
	}
	return a.Settings.Env(k)
}

func deskFlag(v string) bool {
	v = strings.ToLower(v)
	return v == "1" || v == "true" || v == "yes"
}

func (a *App) deskEnabled() bool { return deskFlag(a.deskEnv("PLATFORM_DESKTOP_PAIRING_ENABLED")) }

func (a *App) deskResourcesEnabled() bool {
	return a.deskEnabled() && deskFlag(a.deskEnv("PLATFORM_DESKTOP_RESOURCES_ENABLED"))
}

// ---------- runtime context (desktop_pairing_factory.context) ----------

type deskCtx struct {
	store  *identity.Store
	nonces *identity.Nonces
	signer *Signer
}

// deskSetupError is a failure the Python callers catch together with
// PairingError: OSError (session secret unreadable) and ValueError
// (invalid rate/nonce context).
type deskSetupError struct{ err error }

func (e *deskSetupError) Error() string { return e.err.Error() }
func (e *deskSetupError) Unwrap() error { return e.err }

// deskUnconfigured reports the (PairingError, OSError, ValueError) class.
func deskUnconfigured(err error) bool {
	var pe *identity.PairingError
	var se *deskSetupError
	return errors.As(err, &pe) || errors.As(err, &se)
}

func deskPairingErr(code string, status int) error { return identity.NewPairingError(code, status) }

// deskReadSecret mirrors the factory's O_NOFOLLOW session-secret read: a
// regular file owned by the service user, no group/other bits, 32..4096
// bytes.
func deskReadSecret(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, &deskSetupError{err}
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, &deskSetupError{err}
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 || !ok || int(st.Uid) != os.Geteuid() {
		return nil, deskPairingErr("site_not_configured", 503)
	}
	buf := make([]byte, 4097)
	n, err := f.Read(buf)
	if err != nil && err != io.EOF {
		return nil, &deskSetupError{err}
	}
	if n < 32 || n > 4096 {
		return nil, deskPairingErr("site_not_configured", 503)
	}
	return buf[:n], nil
}

func deskHMAC(key []byte, msg string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(msg))
	return m.Sum(nil)
}

func (a *App) deskOpenDB() (*sql.DB, error) {
	dsn := "file:" + (&url.URL{Path: a.Settings.DBPath()}).EscapedPath() +
		"?_pragma=busy_timeout(30000)&_pragma=foreign_keys(1)&_pragma=journal_mode(WAL)"
	return sql.Open(sqlDriverFor(a.Settings.SchemaMode), dsn)
}

func deskAudit(c *identity.Conn, actor, action, target string, now int64) error {
	_, err := c.Exec("INSERT INTO audit_log (actor, action, target, detail, created_at) VALUES (?,?,?,?,?)",
		actor, action, target, "", now)
	return err
}

// deskContext mirrors desktop_pairing_factory.context(management=...).
// Feature OFF is checked first unless management is set.
func (a *App) deskContext(management bool) (*deskCtx, error) {
	if !management && !a.deskEnabled() {
		return nil, deskPairingErr("not_found", 404)
	}
	origin, siteID, err := identity.Identity(a.Settings.BaseURL, a.deskEnv("PLATFORM_DESKTOP_SITE_ID"))
	if err != nil {
		return nil, err
	}
	secret, err := deskReadSecret(a.Settings.SessionSecretPath())
	if err != nil {
		return nil, err
	}
	load := func(c *identity.Conn, uid any) (*identity.Account, error) {
		u, err := c.QueryRow("SELECT * FROM users WHERE id=?", uid)
		if err != nil || u == nil {
			return nil, err
		}
		plan, err := c.QueryRow("SELECT * FROM plans WHERE id=?", u.Any("plan_id"))
		if err != nil {
			return nil, err
		}
		key, err := c.QueryRow("SELECT key_id FROM gateway_keys WHERE user_id=?", uid)
		if err != nil {
			return nil, err
		}
		stamp := hex.EncodeToString(deskHMAC(secret, "desktop-identity:"+siteID+":"+pyStr(uid)+":"+u.Str("password_hash")))
		var exp *int64
		if !u.Null("expires_at") {
			v := u.Int("expires_at")
			exp = &v
		}
		var planMap map[string]any
		planName := ""
		if plan != nil {
			planMap = map[string]any{"ssh_access": plan.Any("ssh_access")}
			planName = plan.Str("name")
		}
		return &identity.Account{Subject: pyStr(uid), Status: u.Str("status"), ExpiresAt: exp, PasswordStamp: stamp,
			AIEntitled:        plan != nil && key != nil && truthy(key.Any("key_id")),
			WorkspaceEntitled: a.Settings.SSHEnabled && effectiveSSH(map[string]any{"ssh_access": u.Any("ssh_access")}, planMap),
			PlanName:          planName}, nil
	}
	record := func(c *identity.Conn, kind, device string, uid any) error {
		return deskAudit(c, "desktop-user:"+pyStr(uid), "desktop."+kind, device, a.nowUnix())
	}
	manage := func(c *identity.Conn, kind, device string, actor any) error {
		return deskAudit(c, "admin:"+pyStr(actor), "desktop."+kind, device, a.nowUnix())
	}
	rateKey := deskHMAC(secret, "desktop-rate:"+siteID)
	store, err := identity.NewStore(identity.StoreConfig{DB: a.deskOpenDB, Now: a.nowUnix, LoadAccount: load,
		Audit: record, ManagementAudit: manage, Origin: origin, SiteID: siteID, RateKey: rateKey})
	if err != nil {
		if deskUnconfigured(err) {
			return nil, err
		}
		return nil, &deskSetupError{err}
	}
	d := a.desk()
	store.NewToken = func() string { return a.Token(32) }
	store.NewID = d.newID
	if err := carryDesktopPolicy(store, origin, siteID, a.nowUnix()); err != nil {
		return nil, err
	}
	if err := store.Initialize(); err != nil {
		return nil, err
	}
	nonces, err := identity.NewNonces(rateKey, siteID)
	if err != nil {
		return nil, &deskSetupError{err}
	}
	nonces.Rand = d.nonceRand
	return &deskCtx{store: store, nonces: nonces,
		signer: NewSigner(secret, "desktop-consent:"+origin+":"+siteID)}, nil
}

// deskAvailable mirrors desktop_pairing_routes.available(): it returns the
// runtime context when pairing is enabled, configured and allowed by the
// site policy, and nil otherwise. Other errors (database) propagate.
func (a *App) deskAvailable() (*deskCtx, error) {
	if !a.deskEnabled() {
		return nil, nil
	}
	ctx, err := a.deskContext(false)
	if err == nil {
		var st *identity.SiteSettings
		if st, err = ctx.store.SiteSettings(); err == nil {
			if !st.Allowed {
				return nil, nil
			}
			return ctx, nil
		}
	}
	if deskUnconfigured(err) {
		return nil, nil
	}
	return nil, err
}

// ---------- response helpers ----------

// deskSecure mirrors desktop_pairing_routes.secure (headers.update).
func deskSecure(resp *response) *response {
	resp.header.Set("Cache-Control", "no-store")
	resp.header.Set("Pragma", "no-cache")
	resp.header.Set("Referrer-Policy", "no-referrer")
	resp.header.Set("X-Robots-Tag", "noindex, nofollow")
	return resp
}

func deskErrBody(code string) *OMap {
	m := NewOMap()
	m.Set("error", code)
	return m
}

// deskReply mirrors the native routers' reply(): JSON with no-store
// headers plus extra headers (name, value pairs).
func deskReply(status int, body any, extra ...string) *response {
	resp := jsonResponse(status, body)
	resp.header.Set("Cache-Control", "no-store")
	resp.header.Set("Pragma", "no-cache")
	for i := 0; i+1 < len(extra); i += 2 {
		resp.header.Set(extra[i], extra[i+1])
	}
	return resp
}

// deskDecode mirrors desktop_pairing_routes.decode.
func (a *App) deskDecode(ctx *deskCtx, value string) (*OMap, error) {
	v, err := ctx.signer.Loads(value, identity.CodeTTL, a.nowUnix())
	if err == nil {
		if m, ok := v.(*OMap); ok {
			return m, nil
		}
	}
	return nil, deskPairingErr("authorization_expired", 400)
}

func deskOMapPairs(m *OMap) [][2]string {
	var pairs [][2]string
	for _, k := range m.Keys() {
		pairs = append(pairs, [2]string{k, pyStr(m.Value(k))})
	}
	return pairs
}

// ---------- /portal resume (desktop_pairing_routes.resume_response) ----------

func (a *App) deskResume(w http.ResponseWriter, r *http.Request) bool {
	if !a.FeatureAvailable(FeatureDesktop) && a.deskEnabled() {
		// Python's resume_response initializes the desktop tables; only a
		// pending-pairing cookie makes it do anything else, so only then is
		// /portal handed to the fallback.
		if name, _ := deskPendingCookieValue(r); name != "" {
			a.featureFallback(w, r)
			return true
		}
		return false
	}
	resp, err := a.deskResumeResponse(r)
	if err != nil {
		a.logf("instanceweb: desktop resume: %v", err)
		textResponse(500, "Internal Server Error").write(w, r.Method == http.MethodHead)
		return true
	}
	if resp == nil {
		return false
	}
	a.securityHeaders(r, resp)
	resp.write(w, r.Method == http.MethodHead)
	return true
}

func (a *App) deskResumeResponse(r *http.Request) (*response, error) {
	ctx, err := a.deskAvailable()
	if err != nil || ctx == nil {
		return nil, err
	}
	name, value := deskPendingCookieValue(r)
	if name == "" {
		return nil, nil
	}
	target := "/portal#desktop-guide"
	if data, err := a.deskDecode(ctx, value); err == nil {
		if pm, ok := data.Value("params").(*OMap); ok {
			if _, err := identity.AuthorizationParameters(pm.Map(), nil); err == nil {
				target = "/portal/desktop/authorize?" + pyURLEncode(deskOMapPairs(pm))
			}
		}
	}
	resp := deskSecure(redirectResponse(target, 303))
	resp.deleteCookie(name, a.Now(), cookieOpts{path: "/portal", secure: true, httpOnly: true, sameSite: "lax"})
	return resp, nil
}
