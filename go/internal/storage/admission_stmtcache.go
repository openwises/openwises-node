package storage

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"sync"
)

// Statement reuse for the admission repository (P3 perf gate).
//
// Profiling the admission write path showed about half of its time in
// sqlite3_prepare: database/sql over *sql.Conn re-prepares every
// statement on every call. The repository's transaction keeps its
// explicit BEGIN IMMEDIATE on one dedicated connection (the semantics
// are unchanged); inside it, statements now run through the driver
// connection with prepared statements cached per driver connection, so
// each SQL text is compiled once per connection instead of once per
// call. Values are bound and scanned with database/sql's own
// conversions (driver.DefaultParameterConverter, sql.Null* Scan).

// queryer is what the repository helpers run statements through.
type queryer interface {
	QueryRowContext(ctx context.Context, query string, args ...any) rowScanner
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (rowIterator, error)
}

// rowIterator is the subset of *sql.Rows the helpers use.
type rowIterator interface {
	Next() bool
	Scan(dest ...any) error
	Err() error
	Close() error
}

// stmtCache holds prepared statements per driver connection.
type stmtCache struct {
	mu     sync.Mutex
	byConn map[driver.Conn]map[string]driver.Stmt
}

func (c *stmtCache) forConn(dc driver.Conn) map[string]driver.Stmt {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.byConn == nil {
		c.byConn = map[driver.Conn]map[string]driver.Stmt{}
	}
	m := c.byConn[dc]
	if m == nil {
		m = map[string]driver.Stmt{}
		c.byConn[dc] = m
	}
	return m
}

// drop forgets a connection's statements (after a bad connection).
func (c *stmtCache) drop(dc driver.Conn) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, s := range c.byConn[dc] {
		_ = s.Close()
	}
	delete(c.byConn, dc)
}

// driverQueryer runs statements on one driver connection; it is only
// valid inside the sql.Conn.Raw callback that produced it.
type driverQueryer struct {
	dc    driver.Conn
	stmts map[string]driver.Stmt
	cache *stmtCache
}

func (q *driverQueryer) prepare(ctx context.Context, query string) (driver.Stmt, error) {
	if s, ok := q.stmts[query]; ok {
		return s, nil
	}
	pc, ok := q.dc.(driver.ConnPrepareContext)
	if !ok {
		return nil, errors.New("storage: driver lacks PrepareContext")
	}
	s, err := pc.PrepareContext(ctx, query)
	if err != nil {
		return nil, err
	}
	q.stmts[query] = s
	return s, nil
}

func namedArgs(args []any) ([]driver.NamedValue, error) {
	out := make([]driver.NamedValue, len(args))
	for i, a := range args {
		v, err := driver.DefaultParameterConverter.ConvertValue(a)
		if err != nil {
			return nil, fmt.Errorf("storage: argument %d: %w", i+1, err)
		}
		out[i] = driver.NamedValue{Ordinal: i + 1, Value: v}
	}
	return out, nil
}

func (q *driverQueryer) badConn(err error) error {
	if errors.Is(err, driver.ErrBadConn) {
		q.cache.drop(q.dc)
	}
	return err
}

func (q *driverQueryer) ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	s, err := q.prepare(ctx, query)
	if err != nil {
		return nil, q.badConn(err)
	}
	nv, err := namedArgs(args)
	if err != nil {
		return nil, err
	}
	res, err := s.(driver.StmtExecContext).ExecContext(ctx, nv)
	if err != nil {
		return nil, q.badConn(err)
	}
	return res, nil
}

func (q *driverQueryer) QueryContext(ctx context.Context, query string, args ...any) (rowIterator, error) {
	s, err := q.prepare(ctx, query)
	if err != nil {
		return nil, q.badConn(err)
	}
	nv, err := namedArgs(args)
	if err != nil {
		return nil, err
	}
	rows, err := s.(driver.StmtQueryContext).QueryContext(ctx, nv)
	if err != nil {
		return nil, q.badConn(err)
	}
	return &driverRows{rows: rows, vals: make([]driver.Value, len(rows.Columns()))}, nil
}

func (q *driverQueryer) QueryRowContext(ctx context.Context, query string, args ...any) rowScanner {
	rows, err := q.QueryContext(ctx, query, args...)
	return &driverRow{rows: rows, err: err}
}

type driverRows struct {
	rows   driver.Rows
	vals   []driver.Value
	err    error
	closed bool
}

func (r *driverRows) Next() bool {
	if r.closed {
		return false
	}
	if err := r.rows.Next(r.vals); err != nil {
		if err != io.EOF {
			r.err = err
		}
		r.Close()
		return false
	}
	return true
}

func (r *driverRows) Scan(dest ...any) error {
	if len(dest) != len(r.vals) {
		return fmt.Errorf("sql: expected %d destination arguments in Scan, not %d", len(r.vals), len(dest))
	}
	for i, d := range dest {
		if err := scanValue(d, r.vals[i]); err != nil {
			return fmt.Errorf("sql: Scan error on column index %d: %w", i, err)
		}
	}
	return nil
}

func (r *driverRows) Err() error { return r.err }

func (r *driverRows) Close() error {
	if r.closed {
		return nil
	}
	r.closed = true
	return r.rows.Close()
}

type driverRow struct {
	rows rowIterator
	err  error
}

// Scan mirrors (*sql.Row).Scan: sql.ErrNoRows when there is no row.
func (r *driverRow) Scan(dest ...any) error {
	if r.err != nil {
		return r.err
	}
	defer r.rows.Close()
	if !r.rows.Next() {
		if err := r.rows.Err(); err != nil {
			return err
		}
		return sql.ErrNoRows
	}
	if err := r.rows.Scan(dest...); err != nil {
		return err
	}
	return r.rows.Close()
}

// scanValue assigns v to dest with database/sql's own conversion rules
// (via the sql.Null* scanners), including the NULL-into-non-pointer
// error.
func scanValue(dest any, v driver.Value) error {
	switch d := dest.(type) {
	case sql.Scanner:
		return d.Scan(v)
	case *string:
		var n sql.NullString
		if err := n.Scan(v); err != nil {
			return err
		}
		if !n.Valid {
			return fmt.Errorf("converting NULL to string is unsupported")
		}
		*d = n.String
	case *int64:
		var n sql.NullInt64
		if err := n.Scan(v); err != nil {
			return err
		}
		if !n.Valid {
			return fmt.Errorf("converting NULL to int64 is unsupported")
		}
		*d = n.Int64
	case *int:
		var n sql.NullInt64
		if err := n.Scan(v); err != nil {
			return err
		}
		if !n.Valid {
			return fmt.Errorf("converting NULL to int is unsupported")
		}
		*d = int(n.Int64)
	case *[]byte:
		if v == nil {
			*d = nil
			return nil
		}
		var n sql.RawBytes
		switch x := v.(type) {
		case []byte:
			n = append(sql.RawBytes(nil), x...)
		case string:
			n = sql.RawBytes(x)
		default:
			return fmt.Errorf("unsupported Scan, storing driver.Value type %T into type *[]byte", v)
		}
		*d = []byte(n)
	case *any:
		if b, ok := v.([]byte); ok {
			v = append([]byte(nil), b...)
		}
		*d = v
	default:
		return fmt.Errorf("storage: unsupported scan destination %T", dest)
	}
	return nil
}

// sqlQueryer adapts a *sql.DB or *sql.Conn to queryer for the read paths
// that do not run inside the repository transaction.
type sqlQueryer struct {
	q interface {
		QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
		ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
		QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	}
}

func (s sqlQueryer) QueryRowContext(ctx context.Context, query string, args ...any) rowScanner {
	return s.q.QueryRowContext(ctx, query, args...)
}

func (s sqlQueryer) ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	return s.q.ExecContext(ctx, query, args...)
}

func (s sqlQueryer) QueryContext(ctx context.Context, query string, args ...any) (rowIterator, error) {
	return s.q.QueryContext(ctx, query, args...)
}
