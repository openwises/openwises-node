package instanceweb

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"fmt"
	"io"
	"regexp"
	"strings"

	sqlite "modernc.org/sqlite"
)

// Runtime DDL guard for schema mode verify. Every connection of the
// instance web goes through this driver, which inspects statement text
// before it reaches SQLite:
//
//   - CREATE TABLE/INDEX IF NOT EXISTS <name> passes only when <name>
//     already exists (the statement is then a no-op and the schema is
//     unchanged);
//   - any other CREATE, and every ALTER or DROP, is refused with an error.
//
// So in verify mode the service cannot change the schema, whatever path a
// request takes. Lazy mode uses the plain driver (Python behaviour).

const guardedDriverName = "openwises-sqlite-verify"

func init() { sql.Register(guardedDriverName, guardDriver{&sqlite.Driver{}}) }

type guardDriver struct{ d driver.Driver }

func (g guardDriver) Open(name string) (driver.Conn, error) {
	c, err := g.d.Open(name)
	if err != nil {
		return nil, err
	}
	return &guardConn{c: c}, nil
}

// ErrSchemaGuard is returned for refused DDL.
type ErrSchemaGuard struct{ Statement string }

func (e ErrSchemaGuard) Error() string {
	return "instance: schema mode verify refuses DDL (no changes made): " + e.Statement
}

var (
	reDDL          = regexp.MustCompile(`(?is)^\s*(CREATE|ALTER|DROP)\b`)
	reCreateIfNot  = regexp.MustCompile(`(?is)^\s*CREATE\s+(?:UNIQUE\s+)?(TABLE|INDEX)\s+IF\s+NOT\s+EXISTS\s+["\x60\[]?([A-Za-z_][A-Za-z0-9_]*)`)
	sqlStatementSp = regexp.MustCompile(`;`)
)

type guardConn struct{ c driver.Conn }

func (g *guardConn) exists(ctx context.Context, kind, name string) (bool, error) {
	q, ok := g.c.(driver.QueryerContext)
	if !ok {
		return false, fmt.Errorf("schema guard: driver cannot query")
	}
	rows, err := q.QueryContext(ctx, "SELECT 1 FROM sqlite_master WHERE type=? AND name=?",
		[]driver.NamedValue{{Ordinal: 1, Value: strings.ToLower(kind)}, {Ordinal: 2, Value: name}})
	if err != nil {
		return false, err
	}
	defer rows.Close()
	dest := make([]driver.Value, 1)
	err = rows.Next(dest)
	if err == io.EOF {
		return false, nil
	}
	return err == nil, err
}

func (g *guardConn) check(ctx context.Context, query string) error {
	for _, stmt := range sqlStatementSp.Split(query, -1) {
		if !reDDL.MatchString(stmt) {
			continue
		}
		m := reCreateIfNot.FindStringSubmatch(stmt)
		if m == nil {
			return ErrSchemaGuard{strings.Join(strings.Fields(stmt), " ")}
		}
		ok, err := g.exists(ctx, m[1], m[2])
		if err != nil {
			return err
		}
		if !ok {
			return ErrSchemaGuard{strings.Join(strings.Fields(stmt), " ")}
		}
	}
	return nil
}

func (g *guardConn) Prepare(query string) (driver.Stmt, error) {
	return g.PrepareContext(context.Background(), query)
}

func (g *guardConn) PrepareContext(ctx context.Context, query string) (driver.Stmt, error) {
	if err := g.check(ctx, query); err != nil {
		return nil, err
	}
	if p, ok := g.c.(driver.ConnPrepareContext); ok {
		return p.PrepareContext(ctx, query)
	}
	return g.c.Prepare(query)
}

func (g *guardConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	if err := g.check(ctx, query); err != nil {
		return nil, err
	}
	if e, ok := g.c.(driver.ExecerContext); ok {
		return e.ExecContext(ctx, query, args)
	}
	return nil, driver.ErrSkip
}

func (g *guardConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	if err := g.check(ctx, query); err != nil {
		return nil, err
	}
	if q, ok := g.c.(driver.QueryerContext); ok {
		return q.QueryContext(ctx, query, args)
	}
	return nil, driver.ErrSkip
}

func (g *guardConn) Close() error { return g.c.Close() }

func (g *guardConn) Begin() (driver.Tx, error) {
	return g.BeginTx(context.Background(), driver.TxOptions{})
}

func (g *guardConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	if b, ok := g.c.(driver.ConnBeginTx); ok {
		return b.BeginTx(ctx, opts)
	}
	return g.c.Begin() //nolint:staticcheck // fallback for drivers without BeginTx
}

func (g *guardConn) Ping(ctx context.Context) error {
	if p, ok := g.c.(driver.Pinger); ok {
		return p.Ping(ctx)
	}
	return nil
}

func (g *guardConn) ResetSession(ctx context.Context) error {
	if r, ok := g.c.(driver.SessionResetter); ok {
		return r.ResetSession(ctx)
	}
	return nil
}

func (g *guardConn) IsValid() bool {
	if v, ok := g.c.(driver.Validator); ok {
		return v.IsValid()
	}
	return true
}

// sqlDriverFor returns the driver name for a schema mode.
func sqlDriverFor(mode SchemaMode) string {
	if mode == SchemaVerify {
		return guardedDriverName
	}
	return "sqlite"
}
