// Package apiaccess is the per-account grant for calling a node's API from
// outside the cloud workspace (owner 2026-11-14). Off for everyone; only
// the platform admin turns it on, per account. Every change is audited.
// Nodes learn it from the signed sign-in assertion (nodeconfig).
package apiaccess

import (
	"context"
	"database/sql"
	"errors"
	"strings"
)

// Schema is the accounts-DB part (additive).
var Schema = []string{
	`CREATE TABLE IF NOT EXISTS account_api_access(uid TEXT PRIMARY KEY,allowed INTEGER NOT NULL DEFAULT 0,updated INTEGER NOT NULL DEFAULT 0,actor TEXT NOT NULL DEFAULT '')`,
	`CREATE TABLE IF NOT EXISTS account_api_access_audit(uid TEXT NOT NULL,allowed INTEGER NOT NULL,actor TEXT NOT NULL,at INTEGER NOT NULL)`,
}

// SearchLimit is the most accounts one search returns.
const SearchLimit = 20

// Allowed reports the grant of one account; a missing row means no.
func Allowed(ctx context.Context, db *sql.DB, uid string) bool {
	if db == nil || uid == "" {
		return false
	}
	var v int64
	if err := db.QueryRowContext(ctx, `SELECT allowed FROM account_api_access WHERE uid=?`, uid).Scan(&v); err != nil {
		return false
	}
	return v == 1
}

// Manager serves the configuration-channel operations
//
//	apiaccess.search {"q"}                  -> {"accounts": [{"uid","email","allowed"}]}
//	apiaccess.set    {"uid","allow": bool}  -> {"allowed": bool}
type Manager struct {
	DB  func() *sql.DB
	Now func() int64
}

var errRequest = errors.New("Invalid API access request")

// Perform runs one operation (without the "apiaccess." prefix).
func (m Manager) Perform(operation string, payload map[string]any, actor string) (map[string]any, error) {
	if m.DB == nil || m.Now == nil {
		return nil, errRequest
	}
	db := m.DB()
	ctx := context.Background()
	switch operation {
	case "search":
		q, ok := payload["q"].(string)
		q = strings.TrimSpace(q)
		if len(payload) != 1 || !ok || len(q) < 2 || len(q) > 200 {
			return nil, errRequest
		}
		like := "%" + strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(strings.ToLower(q)) + "%"
		rows, err := db.QueryContext(ctx, `SELECT a.id,COALESCE(a.email,''),COALESCE(x.allowed,0) FROM accounts a
 LEFT JOIN account_api_access x ON x.uid=a.id WHERE lower(COALESCE(a.email,'')) LIKE ? ESCAPE '\' OR a.id=?
 ORDER BY a.email LIMIT `+itoa(SearchLimit), like, q)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		out := []any{}
		for rows.Next() {
			var uid, email string
			var allowed int64
			if err := rows.Scan(&uid, &email, &allowed); err != nil {
				return nil, err
			}
			out = append(out, map[string]any{"uid": uid, "email": email, "allowed": allowed == 1})
		}
		return map[string]any{"accounts": out}, rows.Err()
	case "set":
		uid, ok1 := payload["uid"].(string)
		allow, ok2 := payload["allow"].(bool)
		if len(payload) != 2 || !ok1 || !ok2 || uid == "" || len(uid) > 64 || actor == "" {
			return nil, errRequest
		}
		var exists int
		if err := db.QueryRowContext(ctx, `SELECT 1 FROM accounts WHERE id=?`, uid).Scan(&exists); err != nil {
			return nil, errRequest
		}
		v, now := int64(0), m.Now()
		if allow {
			v = 1
		}
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			return nil, err
		}
		defer tx.Rollback()
		if _, err := tx.ExecContext(ctx, `INSERT INTO account_api_access(uid,allowed,updated,actor) VALUES(?,?,?,?)
 ON CONFLICT(uid) DO UPDATE SET allowed=excluded.allowed,updated=excluded.updated,actor=excluded.actor`, uid, v, now, actor); err != nil {
			return nil, err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO account_api_access_audit(uid,allowed,actor,at) VALUES(?,?,?,?)`, uid, v, actor, now); err != nil {
			return nil, err
		}
		if err := tx.Commit(); err != nil {
			return nil, err
		}
		return map[string]any{"allowed": allow}, nil
	}
	return nil, errRequest
}

func itoa(n int) string {
	if n <= 0 {
		return "0"
	}
	s := ""
	for n > 0 {
		s = string(rune('0'+n%10)) + s
		n /= 10
	}
	return s
}
