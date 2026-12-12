package nodeconfig

// audit.go — the one auth_audit writer for nodeconfig changes and for
// operator one-shots (-14b): callers pass the actor and the action text
// and never write the audit SQL themselves.

import (
	"context"
	"database/sql"
)

// Execer is *sql.DB, *sql.Tx or *sql.Conn.
type Execer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

// Audit writes one auth_audit line (actor, action, at).
func Audit(ctx context.Context, db Execer, actor, action string, at int64) error {
	_, err := db.ExecContext(ctx, `INSERT INTO auth_audit(actor,action,at) VALUES(?,?,?)`, actor, action, at)
	return err
}
