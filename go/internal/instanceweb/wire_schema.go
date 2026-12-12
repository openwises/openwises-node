package instanceweb

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"sort"
	"strings"

	"openwises/platform/internal/nodeidentity"
)

// Production schema mode. The Go instance web never migrates platform.db
// and, in verify mode (the default), runs no DDL at all. Python's request
// paths issue CREATE TABLE/INDEX IF NOT EXISTS lazily; the Go port keeps
// those statements, and the schema guard lets them through only when the
// object already exists (a no-op). Startup checks read-only (mode=ro,
// query_only) that the core objects exist and refuses to start otherwise.
// The lazily created feature tables (IM, registration, desktop pairing,
// OAuth state; features.go) are NOT required: while they are absent the
// feature's routes go to the Python fallback, which creates them.

// SchemaMode selects the startup schema policy.
type SchemaMode string

const (
	// SchemaVerify (default): read-only check, refuse to start when an
	// object the service would otherwise create lazily is missing.
	SchemaVerify SchemaMode = "verify"
	// SchemaLazy: Python behaviour, objects are created on first use.
	SchemaLazy SchemaMode = "lazy"
)

// ParseSchemaMode validates -schema / OPENWISES_WEB_SCHEMA.
func ParseSchemaMode(s string) (SchemaMode, error) {
	switch SchemaMode(s) {
	case "", SchemaVerify:
		return SchemaVerify, nil
	case SchemaLazy:
		return SchemaLazy, nil
	}
	return "", fmt.Errorf("instance: invalid schema mode %q (want verify or lazy)", s)
}

// schemaRequired lists the tables/indexes the Go code may CREATE IF NOT
// EXISTS lazily (type, name), plus the platform tables it reads.
var schemaRequired = [][2]string{
	// init_db / payments.init / prompt_audit.init (never created by Go)
	{"table", "users"}, {"table", "plans"}, {"table", "gateway_keys"}, {"table", "kv_store"},
	{"table", "audit_log"}, {"table", "admins"}, {"table", "invites"}, {"table", "ide_access"},
	{"table", "user_profiles"}, {"table", "usage_snapshots"}, {"table", "hook_jobs"},
	{"table", "feedback"}, {"table", "distributions"}, {"table", "upstreams"},
	{"table", "distribution_events"}, {"table", "payment_offers"}, {"table", "payment_orders"},
	{"table", "payment_receipts"}, {"table", "payment_subscriptions"},
	// lazily created by Python request paths (Go keeps the IF NOT EXISTS)
	{"table", "admin_recovery_accounts"}, {"table", "admin_recovery_tokens"}, {"table", "admin_recovery_sends"},
	{"table", "admin_recovery_requests"}, {"table", "admin_recovery_limits"},
	{"index", "admin_recovery_requests_ip"}, {"index", "admin_recovery_email_unique"},
	// im_*, registration_requests/recovery_throttle, desktop_*,
	// portal_oauth_states, user_recovery_* and user_passkeys /
	// passkey_challenges are feature tables (features.go), not required.
}

// schemaRequiredColumns are columns init_db's light migrations add, which
// the Go code reads without migrating.
var schemaRequiredColumns = map[string][]string{
	"users": {"ugroup", "lang", "ssh_access", "win5h_tokens", "day_tokens", "concurrency", "notified_expiring_at"},
	"plans": {"win5h_tokens", "win5h_cost", "day_cost", "concurrency"},
}

// VerifySchema checks the platform DB read-only. It reports every missing
// core object; feature tables are reported by ProbeFeatures instead.
func (st *Store) VerifySchema(ctx context.Context) error { return verifySchemaDB(ctx, st.DB) }

// VerifySchemaReadOnly runs VerifySchema over a mode=ro, query_only
// connection to dbPath (never the read-write store).
func VerifySchemaReadOnly(ctx context.Context, dbPath string) error {
	db, err := openReadOnly(dbPath)
	if err != nil {
		return err
	}
	defer db.Close()
	return verifySchemaDB(ctx, db)
}

func tableColumns(ctx context.Context, db *sql.DB, table string) (map[string]bool, error) {
	rows, err := db.QueryContext(ctx, "SELECT name FROM pragma_table_info(?)", table)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return nil, err
		}
		out[n] = true
	}
	return out, rows.Err()
}

func verifySchemaDB(ctx context.Context, db *sql.DB) error {
	have, err := readSchemaObjects(ctx, db)
	if err != nil {
		return fmt.Errorf("instance: schema check failed: %w", err)
	}
	var missing []string
	for _, o := range schemaRequired {
		if !have[o] {
			missing = append(missing, o[0]+" "+o[1])
		}
	}
	for table, cols := range schemaRequiredColumns {
		if !have[[2]string{"table", table}] {
			continue
		}
		got, err := tableColumns(ctx, db, table)
		if err != nil {
			return fmt.Errorf("instance: schema check failed: %w", err)
		}
		for _, c := range cols {
			if !got[c] {
				missing = append(missing, "column "+table+"."+c)
			}
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		return fmt.Errorf("instance: platform DB schema check failed (schema mode verify, no changes made); missing: %s",
			strings.Join(missing, ", "))
	}
	return nil
}

// SchemaVersion reads PRAGMA schema_version (the schema change counter).
func (st *Store) SchemaVersion(ctx context.Context) (int64, error) {
	var v int64
	err := st.DB.QueryRowContext(ctx, "PRAGMA schema_version").Scan(&v)
	return v, err
}

// DefaultRequiredEnv are the settings the live deployment sets explicitly;
// their config.py defaults (loopback base URL, ~/.local paths, docker
// gateway command) are never right on a real instance, so a missing value
// is a configuration error, not a default.
var DefaultRequiredEnv = []string{"PLATFORM_BASE_URL", "PLATFORM_DATA_DIR", "PLATFORM_CONFIG_DIR",
	"PLATFORM_GATEWAY_CMD", "PLATFORM_GATEWAY_URL"}

// Preflight checks a production start without changing anything: required
// PLATFORM_* values present, an HTTPS canonical base URL, the existing
// platform.db, session.secret (32 bytes; never created here, a new one would
// sign everyone out) and master.key (never created; a new one could not
// decrypt stored secrets), and, in verify mode, the schema.
func Preflight(ctx context.Context, s *Settings, required []string, mode SchemaMode) error {
	var problems []string
	for _, k := range required {
		if strings.TrimSpace(s.Env(k)) == "" {
			problems = append(problems, k+" is not set")
		}
	}
	if s.Env("PLATFORM_BASE_URL") != "" && identity.CanonicalHTTPSOrigin(s.BaseURL) == "" {
		problems = append(problems, "PLATFORM_BASE_URL is not an https origin")
	}
	if fi, err := os.Stat(s.DBPath()); err != nil || !fi.Mode().IsRegular() {
		problems = append(problems, s.DBPath()+" not found")
	}
	if b, err := os.ReadFile(s.SessionSecretPath()); err != nil || len(b) != 32 {
		problems = append(problems, s.SessionSecretPath()+" missing or not 32 bytes")
	}
	if b, err := os.ReadFile(s.MasterKeyPath()); err != nil || len(b) != 32 {
		problems = append(problems, s.MasterKeyPath()+" missing or not 32 bytes")
	}
	if len(problems) > 0 {
		return fmt.Errorf("instance preflight failed: %s", strings.Join(problems, "; "))
	}
	if mode == SchemaVerify {
		if err := VerifySchemaReadOnly(ctx, s.DBPath()); err != nil {
			return err
		}
	}
	return nil
}
