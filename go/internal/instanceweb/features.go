package instanceweb

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"net/http/httputil"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
)

// Lazily created feature tables (RC5).
//
// Python creates the tables of some features on first use (IM through
// db.init_db at Python startup, registration through self_service.schema,
// desktop pairing through the identity store, OAuth state through
// portal_login._schema). The Go service never creates them: in schema mode
// verify a feature whose objects are absent is UNAVAILABLE in Go, and every
// route of that feature is proxied to the Python -fallback, which creates
// the tables as it does today. A read-only re-check (ProbeFeatures over a
// mode=ro, query_only connection) runs at startup, every -feature-recheck
// interval and on SIGHUP; once Python has created the tables, Go takes the
// feature over. Lazy mode (Python behaviour, tests) has every feature on.

// Feature names a group of lazily created objects and the routes using them.
type Feature string

const (
	FeatureIM           Feature = "im"
	FeatureRegistration Feature = "registration"
	FeatureDesktop      Feature = "desktop"
	FeatureOAuth        Feature = "oauth"
	// FeatureRecovery is the USER account recovery realm (user_recovery.py);
	// the administrator realm (admin_recovery_*) stays core.
	FeatureRecovery Feature = "user_recovery"
	FeaturePasskeys Feature = "passkeys"
	// FeatureReview is the independent prompt/content review (prompt_audit):
	// its tables are created by the moderation proxy, never by the web.
	FeatureReview Feature = "review"
)

// featureObjects are the sqlite_master (type, name) entries each feature needs.
var featureObjects = map[Feature][][2]string{
	FeatureIM: {{"table", "im_threads"}, {"table", "im_messages"}, {"index", "idx_im_messages_thread"}},
	// self_service.schema creates both in one script.
	FeatureRegistration: {{"table", "registration_requests"}, {"table", "recovery_throttle"}},
	FeatureDesktop: {{"table", "desktop_site_policy"}, {"table", "desktop_consents"}, {"table", "desktop_devices"},
		{"table", "desktop_codes"}, {"table", "desktop_tokens"}, {"index", "desktop_tokens_device"},
		{"table", "desktop_proofs"}, {"table", "desktop_rate_limits"}},
	FeatureOAuth: {{"table", "portal_oauth_states"}},
	FeatureRecovery: {{"table", "user_recovery_accounts"}, {"index", "user_recovery_email_unique"},
		{"table", "user_recovery_tokens"}, {"table", "user_recovery_sends"}, {"table", "user_recovery_requests"},
		{"index", "user_recovery_requests_ip"}, {"table", "user_recovery_limits"}},
	FeaturePasskeys: {{"table", "user_passkeys"}, {"table", "passkey_challenges"}},
	FeatureReview:   {{"table", "request_audit_records"}, {"index", "request_audit_time"}, {"table", "review_events"}},
}

// Features lists every gated feature, in a fixed order.
var Features = []Feature{FeatureIM, FeatureRegistration, FeatureDesktop, FeatureOAuth, FeatureRecovery, FeaturePasskeys, FeatureReview}

// featureRoutes maps path prefixes to features. A prefix ending in "/"
// matches everything below it; any other entry matches the exact path.
var featureRoutes = []struct {
	prefix  string
	feature Feature
}{
	{"/portal/messages", FeatureIM}, {"/portal/messages/", FeatureIM},
	{"/admin/messages", FeatureIM}, {"/admin/messages/", FeatureIM},
	{"/portal/register", FeatureRegistration}, {"/portal/register/", FeatureRegistration},
	{"/admin/registrations", FeatureRegistration}, {"/admin/registrations/", FeatureRegistration},
	{"/desktop/v1/", FeatureDesktop}, {"/portal/desktop/", FeatureDesktop},
	{"/admin/settings/desktop", FeatureDesktop}, {"/admin/settings/desktop/", FeatureDesktop},
	{"/portal/oauth/", FeatureOAuth},
	// user recovery: the forgot form (GET page and POST request, whose
	// background send uses the tables), the token pages and bind, and the
	// profile page (user_recovery.state). /reset/{token} uses invites only.
	// Since 2026-11-12 the node has none of these pages (one OpenWises
	// account, verification on openwises.com): user_recovery and passkeys
	// gate no route; their tables are kept and still probed.
	// independent review pages and captured prompt records.
	{"/admin/review/", FeatureReview}, {"/admin/prompt-record/", FeatureReview},
}

// FeatureOf returns the feature a request path belongs to ("" for none).
func FeatureOf(path string) Feature {
	for _, fr := range featureRoutes {
		if strings.HasSuffix(fr.prefix, "/") {
			if strings.HasPrefix(path, fr.prefix) {
				return fr.feature
			}
		} else if path == fr.prefix {
			return fr.feature
		}
	}
	return ""
}

// FeatureRouteMap documents the route-to-fallback map (feature -> prefixes).
func FeatureRouteMap() map[Feature][]string {
	out := map[Feature][]string{}
	for _, fr := range featureRoutes {
		p := fr.prefix
		if strings.HasSuffix(p, "/") {
			p += "*"
		}
		out[fr.feature] = append(out[fr.feature], p)
	}
	return out
}

type featureState struct {
	mu    sync.RWMutex
	avail map[Feature]bool // nil: every feature available (lazy mode)
}

var (
	featMu     sync.Mutex
	featStates = map[*App]*featureState{}
)

func (a *App) features() *featureState {
	featMu.Lock()
	defer featMu.Unlock()
	st := featStates[a]
	if st == nil {
		st = &featureState{}
		featStates[a] = st
	}
	return st
}

// FeatureAvailable reports whether Go serves the feature.
func (a *App) FeatureAvailable(f Feature) bool {
	st := a.features()
	st.mu.RLock()
	defer st.mu.RUnlock()
	return st.avail == nil || st.avail[f]
}

// SetFeatures installs a probe result (nil: all available).
func (a *App) SetFeatures(avail map[Feature]bool) {
	st := a.features()
	st.mu.Lock()
	defer st.mu.Unlock()
	if avail == nil {
		st.avail = nil
		return
	}
	cp := map[Feature]bool{}
	for k, v := range avail {
		cp[k] = v
	}
	st.avail = cp
}

// openReadOnly opens platform.db strictly read-only: mode=ro plus
// PRAGMA query_only, through the plain driver (no WAL pragma, no store).
func openReadOnly(path string) (*sql.DB, error) {
	dsn := "file:" + (&url.URL{Path: path}).EscapedPath() +
		"?mode=ro&_pragma=query_only(1)&_pragma=busy_timeout(5000)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	return db, nil
}

// readSchemaObjects lists sqlite_master (type, name) read-only.
func readSchemaObjects(ctx context.Context, db *sql.DB) (map[[2]string]bool, error) {
	rows, err := db.QueryContext(ctx, "SELECT type, name FROM sqlite_master WHERE type IN ('table','index')")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	have := map[[2]string]bool{}
	for rows.Next() {
		var t, n string
		if err := rows.Scan(&t, &n); err != nil {
			return nil, err
		}
		have[[2]string{t, n}] = true
	}
	return have, rows.Err()
}

func featuresFrom(have map[[2]string]bool) map[Feature]bool {
	out := map[Feature]bool{}
	for _, f := range Features {
		ok := true
		for _, o := range featureObjects[f] {
			if !have[o] {
				ok = false
			}
		}
		out[f] = ok
	}
	return out
}

// ProbeFeatures reads which gated features have all their objects, over a
// read-only connection.
func ProbeFeatures(ctx context.Context, dbPath string) (map[Feature]bool, error) {
	db, err := openReadOnly(dbPath)
	if err != nil {
		return nil, err
	}
	defer db.Close()
	have, err := readSchemaObjects(ctx, db)
	if err != nil {
		return nil, fmt.Errorf("instance: feature probe: %w", err)
	}
	return featuresFrom(have), nil
}

// RefreshFeatures re-probes (verify mode only) and logs every change.
func (a *App) RefreshFeatures(ctx context.Context) error {
	if a.Settings.SchemaMode != SchemaVerify {
		a.SetFeatures(nil)
		return nil
	}
	got, err := ProbeFeatures(ctx, a.Settings.DBPath())
	if err != nil {
		return err // keep the previous state
	}
	st := a.features()
	st.mu.Lock()
	prev := st.avail
	st.avail = got
	st.mu.Unlock()
	var notes []string
	for _, f := range Features {
		if prev == nil || prev[f] != got[f] {
			state := "fallback (tables absent)"
			if got[f] {
				state = "served by Go"
			}
			notes = append(notes, string(f)+": "+state)
		}
	}
	if len(notes) > 0 {
		sort.Strings(notes)
		a.logf("instance: features %s", strings.Join(notes, ", "))
	}
	return nil
}

// RunFeatureRecheck re-probes every interval and whenever kick receives.
func (a *App) RunFeatureRecheck(ctx context.Context, every time.Duration, kick <-chan struct{}) {
	var tick <-chan time.Time
	if every > 0 {
		t := time.NewTicker(every)
		defer t.Stop()
		tick = t.C
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick:
		case <-kick:
		}
		if err := a.RefreshFeatures(ctx); err != nil {
			a.logf("instance: feature recheck: %v", err)
		}
	}
}

// featureGate answers a request of an unavailable feature: proxied to the
// fallback, or 503 when there is none. ok=false: Go serves the path.
func (a *App) featureGate(w http.ResponseWriter, r *http.Request) bool {
	f := FeatureOf(r.URL.Path)
	if f == "" || a.FeatureAvailable(f) {
		return false
	}
	a.featureFallback(w, r)
	return true
}

func (a *App) featureFallback(w http.ResponseWriter, r *http.Request) {
	if a.Fallback != nil {
		a.Fallback.ServeHTTP(w, r)
		return
	}
	textResponse(503, "This feature is not available on this service yet.").write(w, r.Method == http.MethodHead)
}

// FallbackProxy is the -fallback reverse proxy to the Python web. Proxied
// answers carry X-Openwises-Fallback: 1 (the Python body is passed through
// unchanged) and the request carries the client IP Go resolved.
func FallbackProxy(target *url.URL) http.Handler {
	rp := httputil.NewSingleHostReverseProxy(target)
	rp.ModifyResponse = func(resp *http.Response) error {
		resp.Header.Set("X-Openwises-Fallback", "1")
		return nil
	}
	director := rp.Director
	rp.Director = func(r *http.Request) {
		ip := ClientIP(r)
		director(r)
		r.Header.Set("X-Platform-Client-Ip", ip)
	}
	return rp
}
