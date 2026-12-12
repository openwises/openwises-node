package instanceweb

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// pilotAbsent is Root's read-only list of objects absent from the pilot's
// platform.db (openwises-pilot-web, schema_version 44). im_* are present.
var pilotAbsent = []string{
	"user_recovery_accounts", "user_recovery_tokens", "user_recovery_sends", "user_recovery_requests", "user_recovery_limits",
	"registration_requests", "recovery_throttle", "user_passkeys", "passkey_challenges",
	"desktop_site_policy", "desktop_consents", "desktop_devices", "desktop_codes", "desktop_tokens", "desktop_proofs",
	"desktop_rate_limits", "portal_oauth_states",
	// indexes (dropped with their tables, listed for the check below)
	"user_recovery_requests_ip", "user_recovery_email_unique", "desktop_tokens_device",
}

// A schema-44-shaped database: Go starts in verify mode, serves the core
// pages and sends each absent feature to the fallback; IM stays on Go.
func TestPilotSchema44(t *testing.T) {
	a := fullyInitializedApp(t, SchemaLazy)
	ctx := context.Background()
	for _, n := range pilotAbsent {
		a.Store.DB.ExecContext(ctx, "DROP TABLE IF EXISTS "+n)
	}
	for _, n := range pilotAbsent {
		if row, _ := a.Store.Row(ctx, "SELECT 1 AS x FROM sqlite_master WHERE name=?", n); row != nil {
			t.Fatalf("setup: %s still present", n)
		}
	}
	for _, n := range []string{"im_threads", "im_messages", "idx_im_messages_thread", "admin_recovery_accounts", "upstreams"} {
		if row, _ := a.Store.Row(ctx, "SELECT 1 AS x FROM sqlite_master WHERE name=?", n); row == nil {
			t.Fatalf("setup: %s missing", n)
		}
	}
	a.Store.Close()
	s := *a.Settings
	s.SchemaMode = SchemaVerify
	if err := Preflight(ctx, &s, nil, SchemaVerify); err != nil {
		t.Fatalf("preflight on schema 44: %v", err)
	}
	before := schemaSnapshot(t, s.DBPath())
	b, err := New(Options{Settings: &s, UIVersion: a.UIVersion})
	if err != nil {
		t.Fatalf("Go does not start on schema 44: %v", err)
	}
	t.Cleanup(func() { b.Store.Close() })
	b.Now, b.Token, b.Pages.loc = a.Now, a.Token, a.Pages.loc
	py := newPyStub(t)
	b.Fallback = FallbackProxy(mustURL(t, py.srv.URL))
	// review tables exist on the pilot: its Python moderation proxy created
	// them (prompt_audit.init); they are not in Root's absent list.
	want := map[Feature]bool{FeatureIM: true, FeatureReview: true}
	for _, f := range Features {
		if b.FeatureAvailable(f) != want[f] {
			t.Fatalf("feature %s available=%v on schema 44", f, b.FeatureAvailable(f))
		}
	}
	// every absent feature's routes: fallback
	for _, p := range featureProbePaths {
		if retiredSignInRoute(p.method, p.path) != "" {
			continue // retired before routing (node_signin.go)
		}
		rec := serve(b, p.method, p.path)
		onFallback := rec.Header().Get("X-Openwises-Fallback") == "1"
		if onFallback != (p.f != FeatureIM) {
			t.Errorf("%s %s: fallback=%v (feature %s)", p.method, p.path, onFallback, p.f)
		}
	}
	py.take()
	// core pages served by Go, without errors
	user, _ := b.Store.Row(ctx, "SELECT id, password_hash FROM users WHERE status='active' ORDER BY id LIMIT 1")
	us := NewOMap()
	us.Set("role", "user")
	us.Set("uid", user["id"])
	us.Set("pw", last12(pyStr(user["password_hash"])))
	uc, _ := b.Signer.Dumps(us, b.nowUnix())
	as := NewOMap()
	as.Set("role", "admin")
	as.Set("admin_id", int64(1))
	as.Set("admin_user", "admin")
	as.Set("admin_rev", int64(0))
	as.Set("seen", b.nowUnix())
	as.Set("csrf", "c")
	ac, _ := b.Signer.Dumps(as, b.nowUnix())
	for _, c := range []struct {
		path, cookie string
	}{{"/", ""}, {"/healthz", ""}, {"/login", ""}, {"/portal/login", ""}, {"/admin/login", ""},
		{"/portal", uc}, {"/portal/billing", uc}, {"/portal/messages", uc}, {"/admin/registrations", ""},
		{"/admin", ac}, {"/admin/plans", ac}, {"/admin/messages", ac},
	} {
		var ck []*http.Cookie
		if c.cookie != "" {
			ck = append(ck, &http.Cookie{Name: sessionCookie, Value: c.cookie})
		}
		rec := serve(b, "GET", c.path, ck...)
		fb := rec.Header().Get("X-Openwises-Fallback") == "1"
		if c.path == "/admin/registrations" {
			if !fb {
				t.Errorf("/admin/registrations not on the fallback")
			}
			continue
		}
		if fb || rec.Code >= 500 {
			t.Errorf("GET %s: %d fallback=%v %s", c.path, rec.Code, fb, strings.SplitN(rec.Body.String(), "\n", 2)[0])
		}
	}
	if h := py.take(); len(h) != 1 || h[0] != "GET /admin/registrations" {
		t.Errorf("python saw %v", h)
	}
	if after := schemaSnapshot(t, s.DBPath()); after != before {
		t.Fatalf("schema changed on schema 44:\n%s\n---\n%s", before, after)
	}
}

func mustURL(t *testing.T, s string) *url.URL {
	u, err := url.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return u
}
