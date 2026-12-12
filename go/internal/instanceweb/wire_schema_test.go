package instanceweb

import (
	"context"
	"errors"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"openwises/platform/internal/nodeidentity"
)

// lazyDDL is every lazy CREATE IF NOT EXISTS the Go code may issue (except
// portal_oauth_states), run once in lazy mode to build a "fully initialized"
// database like the live one.
func lazyDDL() []string {
	return []string{acctPasskeyDDL, acctRegistrationDDL, usrRegistrationSchema, acctRecoveryDDL, admRecoverySchema}
}

func fullyInitializedApp(t *testing.T, mode SchemaMode) *App {
	t.Helper()
	g := loadGolden(t)
	a, _ := goldenApp(t, g, "base")
	ctx := context.Background()
	for _, ddl := range lazyDDL() {
		if _, err := a.Store.DB.ExecContext(ctx, ddl); err != nil {
			t.Fatalf("lazy ddl: %v", err)
		}
	}
	// desktop tables: create through the identity store schema once.
	if _, err := a.Store.DB.ExecContext(ctx, identity.GrantSchema); err != nil {
		t.Fatalf("desk ddl: %v", err)
	}
	if mode == SchemaVerify {
		a.Store.Close()
		a.Settings.SchemaMode = SchemaVerify
		st, err := OpenStore(a.Settings)
		if err != nil {
			t.Fatal(err)
		}
		a.Store = st
		t.Cleanup(func() { st.Close() })
	}
	return a
}

func TestSchemaGuardVerifyMode(t *testing.T) {
	a := fullyInitializedApp(t, SchemaVerify)
	ctx := context.Background()
	if err := a.Store.VerifySchema(ctx); err != nil {
		t.Fatalf("verify on initialized DB: %v", err)
	}
	before, _ := a.Store.SchemaVersion(ctx)
	// no-op lazy statements pass
	for _, ddl := range lazyDDL() {
		if _, err := a.Store.DB.ExecContext(ctx, ddl); err != nil {
			t.Fatalf("no-op ddl refused: %v", err)
		}
	}
	if v, _ := a.Store.SchemaVersion(ctx); v != before {
		t.Fatalf("schema_version %d -> %d after no-op DDL", before, v)
	}
	for _, bad := range []string{"CREATE TABLE IF NOT EXISTS brand_new (x)", "CREATE TABLE t2 (x)",
		"ALTER TABLE users ADD COLUMN zz TEXT", "DROP TABLE feedback", "create index if not exists nope on users(email)",
		"SELECT 1; DROP TABLE plans"} {
		_, err := a.Store.DB.ExecContext(ctx, bad)
		var ge ErrSchemaGuard
		if !errors.As(err, &ge) {
			t.Fatalf("%q: err = %v, want ErrSchemaGuard", bad, err)
		}
	}
	if v, _ := a.Store.SchemaVersion(ctx); v != before {
		t.Fatalf("schema_version changed by refused DDL: %d -> %d", before, v)
	}
	// the single allowed object
	if _, err := a.Store.DB.ExecContext(ctx, oauthStateDDL); err != nil {
		t.Fatalf("portal_oauth_states: %v", err)
	}
}

func TestVerifySchemaReportsMissing(t *testing.T) {
	g := loadGolden(t)
	a, _ := goldenApp(t, g, "base") // no lazy tables yet
	err := a.Store.VerifySchema(context.Background())
	if err == nil || !strings.Contains(err.Error(), "table admin_recovery_accounts") || strings.Contains(err.Error(), "portal_oauth_states") ||
		strings.Contains(err.Error(), "user_passkeys") || strings.Contains(err.Error(), "user_recovery") {
		t.Fatalf("verify: %v", err)
	}
}

// TestVerifyModeServesWithoutDDL runs every slice-1 GET page and the login
// POST against a fully initialized DB in verify mode: schema unchanged.
func TestVerifyModeServesWithoutDDL(t *testing.T) {
	a := fullyInitializedApp(t, SchemaVerify)
	ctx := context.Background()
	if _, err := a.Store.DB.ExecContext(ctx, oauthStateDDL); err != nil {
		t.Fatal(err)
	}
	before, _ := a.Store.SchemaVersion(ctx)
	for _, p := range []string{"/", "/portal/login", "/portal", "/portal/billing", "/portal/register", "/portal/forgot",
		"/admin/login", "/help/admin-password", "/portal/passkeys", "/portal/profile", "/healthz"} {
		rec := httptest.NewRecorder()
		a.ServeHTTP(rec, httptest.NewRequest("GET", "https://node.example.invalid"+p, nil))
		if rec.Code >= 500 {
			t.Fatalf("%s: %d %s", p, rec.Code, rec.Body.String())
		}
	}
	if v, _ := a.Store.SchemaVersion(ctx); v != before {
		t.Fatalf("schema_version %d -> %d while serving", before, v)
	}
}

func TestPreflight(t *testing.T) {
	g := loadGolden(t)
	a, _ := goldenApp(t, g, "base")
	ctx := context.Background()
	s := *a.Settings
	err := Preflight(ctx, &s, DefaultRequiredEnv, SchemaLazy)
	if err == nil || !strings.Contains(err.Error(), "PLATFORM_GATEWAY_CMD is not set") {
		t.Fatalf("missing env not reported: %v", err)
	}
	env := map[string]string{"PLATFORM_BASE_URL": "https://node.example.invalid", "PLATFORM_DATA_DIR": s.DataDir,
		"PLATFORM_CONFIG_DIR": s.ConfigDir, "PLATFORM_GATEWAY_CMD": "true", "PLATFORM_GATEWAY_URL": "https://gw"}
	s.Env = func(k string) string { return env[k] }
	if err := Preflight(ctx, &s, DefaultRequiredEnv, SchemaLazy); err != nil {
		t.Fatalf("good config: %v", err)
	}
	if err := Preflight(ctx, &s, DefaultRequiredEnv, SchemaVerify); err == nil || !strings.Contains(err.Error(), "schema check failed") {
		t.Fatalf("verify on uninitialized DB: %v", err)
	}
	os.Remove(s.SessionSecretPath())
	if err := Preflight(ctx, &s, DefaultRequiredEnv, SchemaLazy); err == nil || !strings.Contains(err.Error(), "session.secret") {
		t.Fatalf("missing secret: %v", err)
	}
	if _, err := os.Stat(s.SessionSecretPath()); err == nil {
		t.Fatal("preflight created session.secret")
	}
}

// TestNewInVerifyModeRunsNoDDL constructs a fresh App (all appInits) in
// verify mode on a fully initialized DB: schema_version is unchanged.
func TestNewInVerifyModeRunsNoDDL(t *testing.T) {
	lazy := fullyInitializedApp(t, SchemaLazy)
	ctx := context.Background()
	if _, err := lazy.Store.DB.ExecContext(ctx, oauthStateDDL); err != nil {
		t.Fatal(err)
	}
	before, _ := lazy.Store.SchemaVersion(ctx)
	s := *lazy.Settings
	s.SchemaMode = SchemaVerify
	a, err := New(Options{Settings: &s, UIVersion: "t"})
	if err != nil {
		t.Fatal(err)
	}
	defer a.Store.Close()
	if after, _ := a.Store.SchemaVersion(ctx); after != before {
		t.Fatalf("schema_version %d -> %d after New", before, after)
	}
}
