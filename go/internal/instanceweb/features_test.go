package instanceweb

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"openwises/platform/internal/modproxy"
	"os"
	"sort"
	"strings"
	"sync"
	"testing"

	"openwises/platform/internal/nodeidentity"
)

const pyIMDDL = `CREATE TABLE IF NOT EXISTS im_threads (
    id INTEGER PRIMARY KEY, user_id INTEGER UNIQUE NOT NULL REFERENCES users(id), created_at INTEGER NOT NULL,
    last_at INTEGER NOT NULL DEFAULT 0, last_sender TEXT NOT NULL DEFAULT '',
    admin_seen_id INTEGER NOT NULL DEFAULT 0, user_seen_id INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS im_messages (id INTEGER PRIMARY KEY, thread_id INTEGER NOT NULL REFERENCES im_threads(id),
    sender TEXT NOT NULL CHECK(sender IN ('admin','user')), body TEXT NOT NULL, created_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS idx_im_messages_thread ON im_messages(thread_id, id);`

func TestFeatureOf(t *testing.T) {
	for p, want := range map[string]Feature{
		"/portal/messages": FeatureIM, "/portal/messages/poll": FeatureIM, "/portal/messages/send": FeatureIM,
		"/admin/messages": FeatureIM, "/admin/messages/unread": FeatureIM, "/admin/messages/3/send": FeatureIM,
		"/portal/register": FeatureRegistration, "/portal/register/verify/tok": FeatureRegistration,
		"/admin/registrations": FeatureRegistration, "/admin/registrations/4/approve": FeatureRegistration,
		"/desktop/v1/metadata": FeatureDesktop, "/desktop/v1/token": FeatureDesktop, "/desktop/v1/chat/completions": FeatureDesktop,
		"/portal/desktop/authorize": FeatureDesktop, "/portal/desktop/devices": FeatureDesktop, "/portal/desktop/config": FeatureDesktop,
		"/admin/settings/desktop": FeatureDesktop, "/admin/settings/desktop/policy": FeatureDesktop,
		"/portal/oauth/google/start": FeatureOAuth, "/portal/oauth/github/callback": FeatureOAuth,
		"/portal/forgot": "", "/portal/recovery/email": "", "/portal/profile": "", "/portal/passkeys": "",
		"/portal/profile/avatar": "", "/portal/profile/password": "", "/reset/tok": "", "/help/admin-password": "",
		"/portal": "", "/admin/settings": "", "/admin/settings/desktopx": "",
		"/portal/registerx": "", "/admin/messagesx": "", "/login": "", "/admin/recovery/settings": "",
	} {
		if got := FeatureOf(p); got != want {
			t.Errorf("FeatureOf(%q) = %q, want %q", p, got, want)
		}
	}
}

type pyStub struct {
	mu   sync.Mutex
	hits []string
	srv  *httptest.Server
}

func newPyStub(t *testing.T) *pyStub {
	s := &pyStub{}
	s.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.hits = append(s.hits, r.Method+" "+r.URL.Path)
		s.mu.Unlock()
		w.Header().Set("Content-Type", "text/plain")
		io.WriteString(w, "python:"+r.URL.Path)
	}))
	t.Cleanup(s.srv.Close)
	return s
}

func (s *pyStub) take() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	h := s.hits
	s.hits = nil
	return h
}

// schemaSnapshot is sqlite_master (type, name, sql) plus schema_version,
// read read-only.
func schemaSnapshot(t *testing.T, path string) string {
	db, err := openReadOnly(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	rows, err := db.Query("SELECT type, name, COALESCE(sql,'') FROM sqlite_master ORDER BY type, name")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var a, b, c string
		rows.Scan(&a, &b, &c)
		out = append(out, a+" "+b+" "+c)
	}
	var v int64
	db.QueryRow("PRAGMA schema_version").Scan(&v)
	sort.Strings(out)
	return strings.Join(out, "\n") + fmt.Sprintf("\nschema_version %d", v)
}

// featureLessApp: a fully initialized DB with every feature's objects
// dropped, served in schema mode verify with a Python fallback stub.
func featureLessApp(t *testing.T) (*App, *pyStub) {
	t.Helper()
	a := fullyInitializedApp(t, SchemaLazy)
	ctx := context.Background()
	for _, f := range Features {
		for _, o := range featureObjects[f] {
			if o[0] == "table" {
				if _, err := a.Store.DB.ExecContext(ctx, "DROP TABLE IF EXISTS "+o[1]); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	a.Store.Close()
	a.Settings.SchemaMode = SchemaVerify
	st, err := OpenStore(a.Settings)
	if err != nil {
		t.Fatal(err)
	}
	a.Store = st
	t.Cleanup(func() { st.Close() })
	py := newPyStub(t)
	u, _ := url.Parse(py.srv.URL)
	a.Fallback = FallbackProxy(u)
	if err := a.RefreshFeatures(ctx); err != nil {
		t.Fatal(err)
	}
	return a, py
}

var featureProbePaths = []struct {
	method, path string
	f            Feature
}{
	{"GET", "/portal/messages", FeatureIM}, {"GET", "/portal/messages/poll", FeatureIM}, {"POST", "/portal/messages/send", FeatureIM},
	{"GET", "/admin/messages", FeatureIM}, {"GET", "/admin/messages/unread", FeatureIM}, {"GET", "/admin/messages/1", FeatureIM},
	{"POST", "/admin/messages/1/send", FeatureIM},
	{"GET", "/portal/register", FeatureRegistration}, {"POST", "/portal/register", FeatureRegistration},
	{"GET", "/portal/register/verify/tok", FeatureRegistration}, {"GET", "/admin/registrations", FeatureRegistration},
	{"POST", "/admin/registrations/1/approve", FeatureRegistration},
	{"GET", "/desktop/v1/metadata", FeatureDesktop}, {"POST", "/desktop/v1/token", FeatureDesktop},
	{"GET", "/desktop/v1/models", FeatureDesktop}, {"GET", "/portal/desktop/authorize", FeatureDesktop},
	{"POST", "/portal/desktop/config", FeatureDesktop}, {"GET", "/portal/desktop/devices", FeatureDesktop},
	{"GET", "/admin/settings/desktop", FeatureDesktop}, {"POST", "/admin/settings/desktop/policy", FeatureDesktop},
	{"POST", "/portal/oauth/google/start", FeatureOAuth}, {"GET", "/portal/oauth/google/callback", FeatureOAuth},
}

func serve(a *App, method, path string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, "https://node.example.invalid"+path, strings.NewReader(""))
	req.RemoteAddr = "testclient:50000"
	if method == "POST" {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for _, c := range cookies {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	a.ServeHTTP(rec, req)
	return rec
}

func TestFeatureAbsentTablesGoToFallbackWithoutDDL(t *testing.T) {
	a, py := featureLessApp(t)
	for _, f := range Features {
		if a.FeatureAvailable(f) {
			t.Fatalf("feature %s available with its tables dropped", f)
		}
	}
	if err := VerifySchemaReadOnly(context.Background(), a.Settings.DBPath()); err != nil {
		t.Fatalf("core schema must verify without feature tables: %v", err)
	}
	before := schemaSnapshot(t, a.Settings.DBPath())
	for _, p := range featureProbePaths {
		if retiredSignInRoute(p.method, p.path) != "" {
			continue // retired before routing, never on the fallback (node_signin.go)
		}
		rec := serve(a, p.method, p.path)
		if rec.Header().Get("X-Openwises-Fallback") != "1" || rec.Body.String() != "python:"+p.path {
			t.Errorf("%s %s: status %d fallback %q body %q", p.method, p.path, rec.Code, rec.Header().Get("X-Openwises-Fallback"), rec.Body.String())
		}
		if h := py.take(); len(h) != 1 || h[0] != p.method+" "+p.path {
			t.Errorf("%s %s: python saw %v", p.method, p.path, h)
		}
	}
	// non-feature routes stay on Go
	for _, p := range []string{"/login", "/healthz", "/portal/login"} {
		if rec := serve(a, "GET", p); rec.Header().Get("X-Openwises-Fallback") != "" {
			t.Errorf("%s went to the fallback", p)
		}
	}
	if h := py.take(); len(h) != 0 {
		t.Errorf("python saw %v for Go routes", h)
	}
	if after := schemaSnapshot(t, a.Settings.DBPath()); after != before {
		t.Fatalf("schema changed:\nbefore %s\nafter %s", before, after)
	}
	// The guard itself refuses the lazy DDL of an absent feature table.
	for _, ddl := range []string{oauthStateDDL, acctRegistrationDDL, identity.GrantSchema, pyIMDDL, acctRecoveryDDL, acctPasskeyDDL} {
		var ge ErrSchemaGuard
		if _, err := a.Store.DB.Exec(ddl); !errors.As(err, &ge) {
			t.Fatalf("guard let absent-table DDL through: %v", err)
		}
	}
	if after := schemaSnapshot(t, a.Settings.DBPath()); after != before {
		t.Fatal("schema changed by refused DDL")
	}
}

func TestFeatureAbsentWithoutFallbackIs503(t *testing.T) {
	a, _ := featureLessApp(t)
	a.Fallback = nil
	if rec := serve(a, "GET", "/portal/messages"); rec.Code != 503 {
		t.Fatalf("status %d", rec.Code)
	}
}

// Python creates the tables (lazily, its own DDL); after the read-only
// re-check Go serves the feature.
func TestFeatureTakeoverAfterTablesAppear(t *testing.T) {
	a, py := featureLessApp(t)
	py1, err := sql.Open("sqlite", "file:"+a.Settings.DBPath()+"?_pragma=busy_timeout(30000)")
	if err != nil {
		t.Fatal(err)
	}
	defer py1.Close()
	paths := map[Feature]string{FeatureIM: "/portal/messages", FeatureRegistration: "/admin/registrations",
		FeatureDesktop: "/desktop/v1/metadata", FeatureOAuth: "/portal/oauth/google/callback",
		FeatureReview: "/admin/review/prompt"} // user_recovery and passkeys gate no route (2026-11-12)
	ddl := map[Feature]string{FeatureIM: pyIMDDL, FeatureRegistration: acctRegistrationDDL,
		FeatureDesktop: identity.GrantSchema, FeatureOAuth: oauthStateDDL,
		FeatureRecovery: acctRecoveryDDL, FeaturePasskeys: acctPasskeyDDL, FeatureReview: modproxy.PromptAuditSchema}
	for _, f := range Features {
		if paths[f] == "" {
			if _, err := py1.Exec(ddl[f]); err != nil {
				t.Fatalf("python ddl %s: %v", f, err)
			}
			if err := a.RefreshFeatures(context.Background()); err != nil || !a.FeatureAvailable(f) {
				t.Fatalf("%s: not available after its tables appeared (%v)", f, err)
			}
			continue
		}
		if rec := serve(a, "GET", paths[f]); rec.Header().Get("X-Openwises-Fallback") != "1" {
			t.Fatalf("%s: not on fallback before the tables exist", f)
		}
		py.take()
		if _, err := py1.Exec(ddl[f]); err != nil {
			t.Fatalf("python ddl %s: %v", f, err)
		}
		if rec := serve(a, "GET", paths[f]); rec.Header().Get("X-Openwises-Fallback") != "1" {
			t.Fatalf("%s: switched before the re-check", f)
		}
		py.take()
		if err := a.RefreshFeatures(context.Background()); err != nil {
			t.Fatal(err)
		}
		if !a.FeatureAvailable(f) {
			t.Fatalf("%s: not available after its tables appeared", f)
		}
		rec := serve(a, "GET", paths[f])
		if rec.Header().Get("X-Openwises-Fallback") != "" || strings.HasPrefix(rec.Body.String(), "python:") {
			t.Fatalf("%s: still on fallback after takeover (%d %q)", f, rec.Code, rec.Body.String())
		}
		if h := py.take(); len(h) != 0 {
			t.Fatalf("%s: python saw %v after takeover", f, h)
		}
	}
}

// The recheck loop reacts to a kick (SIGHUP in cmd/instance).
func TestFeatureRecheckOnKick(t *testing.T) {
	a, _ := featureLessApp(t)
	py1, _ := sql.Open("sqlite", "file:"+a.Settings.DBPath())
	defer py1.Close()
	if _, err := py1.Exec(pyIMDDL); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	kick := make(chan struct{})
	done := make(chan struct{})
	go func() { a.RunFeatureRecheck(ctx, 0, kick); close(done) }()
	kick <- struct{}{}
	kick <- struct{}{} // second send returns once the first refresh finished
	cancel()
	<-done
	if !a.FeatureAvailable(FeatureIM) {
		t.Fatal("IM not taken over after the kick")
	}
}

// Desktop pending-pairing resume on /portal goes to Python while the
// desktop tables are absent.
func TestFeatureDesktopResumeFallback(t *testing.T) {
	a, py := featureLessApp(t)
	env := a.Settings.Env
	a.Settings.Env = func(k string) string {
		if k == "PLATFORM_DESKTOP_PAIRING_ENABLED" {
			return "1"
		}
		if env != nil {
			return env(k)
		}
		return ""
	}
	rec := serve(a, "GET", "/portal", &http.Cookie{Name: deskPendingCookie, Value: "x"})
	if rec.Header().Get("X-Openwises-Fallback") != "1" {
		t.Fatalf("resume not on fallback: %d", rec.Code)
	}
	py.take()
	if rec := serve(a, "GET", "/portal"); rec.Header().Get("X-Openwises-Fallback") != "" {
		t.Fatal("/portal without a pending pairing went to the fallback")
	}
}

type fileStamp struct {
	mtime int64
	size  int64
	sum   [32]byte
}

func stampOf(t *testing.T, p string) fileStamp {
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatalf("stat %s: %v", p, err)
	}
	b, _ := os.ReadFile(p)
	return fileStamp{fi.ModTime().UnixNano(), fi.Size(), sha256.Sum256(b)}
}

// Preflight (and the verify path) never write: platform.db and its WAL are
// byte-identical with the same mtime, while a writer (Python) holds the
// database open with uncheckpointed WAL frames.
func TestPreflightNeverWrites(t *testing.T) {
	a, _ := featureLessApp(t)
	ctx := context.Background()
	if _, err := a.Store.DB.ExecContext(ctx, "INSERT OR REPLACE INTO kv_store(key, value, updated_at) VALUES('rc5_probe', x'00', 1)"); err != nil {
		t.Fatal(err)
	}
	db, wal := a.Settings.DBPath(), a.Settings.DBPath()+"-wal"
	if fi, err := os.Stat(wal); err != nil || fi.Size() == 0 {
		t.Fatalf("test setup: WAL missing or empty: %v", err)
	}
	b1, w1 := stampOf(t, db), stampOf(t, wal)
	for i := 0; i < 3; i++ {
		if err := Preflight(ctx, a.Settings, nil, SchemaVerify); err != nil {
			t.Fatalf("preflight: %v", err)
		}
		if _, err := ProbeFeatures(ctx, db); err != nil {
			t.Fatal(err)
		}
		if err := VerifySchemaReadOnly(ctx, db); err != nil {
			t.Fatal(err)
		}
	}
	if b2, w2 := stampOf(t, db), stampOf(t, wal); b2 != b1 || w2 != w1 {
		t.Fatalf("preflight changed files: db %v -> %v, wal %v -> %v", b1, b2, w1, w2)
	}
	// with no other connection open: still no change to the main file
	a.Store.Close()
	b3 := stampOf(t, db)
	if err := Preflight(ctx, a.Settings, nil, SchemaVerify); err != nil {
		t.Fatal(err)
	}
	if b4 := stampOf(t, db); b4 != b3 {
		t.Fatal("preflight changed platform.db with no writer open")
	}
}

func TestPreflightRefusesMissingCoreTable(t *testing.T) {
	a, _ := featureLessApp(t)
	if _, err := a.Store.DB.Exec("PRAGMA foreign_keys=OFF"); err != nil {
		t.Fatal(err)
	}
	raw, _ := sql.Open("sqlite", "file:"+a.Settings.DBPath())
	defer raw.Close()
	if _, err := raw.Exec("DROP TABLE feedback"); err != nil {
		t.Fatal(err)
	}
	err := Preflight(context.Background(), a.Settings, nil, SchemaVerify)
	if err == nil || !strings.Contains(err.Error(), "table feedback") {
		t.Fatalf("preflight: %v", err)
	}
	for _, f := range []string{"im_threads", "registration_requests", "desktop_tokens", "portal_oauth_states", "user_recovery", "passkey"} {
		if strings.Contains(err.Error(), f) {
			t.Fatalf("feature table %s reported as required: %v", f, err)
		}
	}
}

// read-only connection refuses writes outright
func TestOpenReadOnlyRefusesWrites(t *testing.T) {
	a, _ := featureLessApp(t)
	db, err := openReadOnly(a.Settings.DBPath())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec("INSERT INTO kv_store(key, value, updated_at) VALUES('x', x'00', 1)"); err == nil {
		t.Fatal("write through the read-only connection succeeded")
	}
}
