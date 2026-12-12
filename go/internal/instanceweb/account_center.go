package instanceweb

import (
	"context"
	"database/sql"
	"net/http"
	"strings"
)

// One account for the whole platform (owner 2026-11-12): every
// verification happens on openwises.com. The node has no password change,
// password reset, recovery email or passkey pages for buyers or for the
// node admin; its profile links to the OpenWises account security page.
// The old addresses send visitors to the main-site reset so bookmarks and
// old mails still lead somewhere useful. The data tables (user_recovery_*,
// admin_recovery_*, user_passkeys, passkey_challenges, invites) are kept.

func init() {
	registerRoutes(
		route{methods("GET"), exact("/portal/forgot"), (*App).accountForgotRedirect},
		route{methods("GET"), exact("/help/admin-password"), (*App).accountForgotRedirect},
	)
}

// GET /portal/forgot, GET /help/admin-password
func (a *App) accountForgotRedirect(_ http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
	resp := redirectResponse(a.accountCenterURL(r.Context(), "/account/forgot"), 303)
	resp.header.Set("Cache-Control", "no-store")
	resp.header.Set("Referrer-Policy", "no-referrer")
	return resp, nil
}

// ---- small query helpers (formerly in acct_recovery.go) ----

type acctQuerier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

func acctQRow(c context.Context, q acctQuerier, query string, args ...any) (map[string]any, error) {
	rows, err := q.QueryContext(c, query, args...)
	if err != nil {
		return nil, err
	}
	out, err := scanRows(rows)
	if err != nil || len(out) == 0 {
		return map[string]any(nil), err
	}
	return out[0], nil
}

func acctCount(c context.Context, q acctQuerier, query string, args ...any) (int64, error) {
	row, err := acctQRow(c, q, query, args...)
	if err != nil || row == nil {
		return 0, err
	}
	for _, v := range row {
		n, _ := toInt64(v)
		return n, nil
	}
	return 0, nil
}

// The kept tables' schemas (schema checks and tests still name them).
const (
	acctRecNS    = "user_recovery"
	acctRecIDCol = "user_id"
)

var acctRecoveryDDL = strings.NewReplacer("{ns}", acctRecNS, "{id}", acctRecIDCol).Replace(`
    CREATE TABLE IF NOT EXISTS {ns}_accounts(
      {id} INTEGER PRIMARY KEY, email TEXT, pending_email TEXT,
      verified_at INTEGER, revision INTEGER NOT NULL DEFAULT 0);
    CREATE UNIQUE INDEX IF NOT EXISTS {ns}_email_unique ON {ns}_accounts(email) WHERE email IS NOT NULL;
    CREATE TABLE IF NOT EXISTS {ns}_tokens(
      digest TEXT PRIMARY KEY, {id} INTEGER NOT NULL, kind TEXT NOT NULL,
      email TEXT NOT NULL, password_stamp TEXT NOT NULL, created_at INTEGER NOT NULL,
      expires_at INTEGER NOT NULL, used_at INTEGER);
    CREATE TABLE IF NOT EXISTS {ns}_sends(
      id INTEGER PRIMARY KEY, {id} INTEGER NOT NULL, created_at INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS {ns}_requests(
      ip_hash TEXT NOT NULL, created_at INTEGER NOT NULL);
    CREATE INDEX IF NOT EXISTS {ns}_requests_ip ON {ns}_requests(ip_hash,created_at);
    CREATE TABLE IF NOT EXISTS {ns}_limits(
      id INTEGER PRIMARY KEY CHECK(id=1), cooldown INTEGER NOT NULL,
      account_hour INTEGER NOT NULL, account_day INTEGER NOT NULL,
      global_day INTEGER NOT NULL, ip_hour INTEGER NOT NULL);
    `)

const acctPasskeyDDL = `CREATE TABLE IF NOT EXISTS user_passkeys (
      credential_id BLOB PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id),
      public_key BLOB NOT NULL, sign_count INTEGER NOT NULL, name TEXT NOT NULL,
      created_at INTEGER NOT NULL);
      CREATE TABLE IF NOT EXISTS passkey_challenges (
      id TEXT PRIMARY KEY, kind TEXT NOT NULL, binding TEXT NOT NULL,
      user_id INTEGER, challenge BLOB NOT NULL, expires_at INTEGER NOT NULL);`
