package instanceweb

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

// Store opens the instance's existing platform.db in place (schema owned
// by platform/app/db.py; in schema mode verify this package runs no DDL
// against it, see schema_guard.go and features.go).
//
// Rows are returned as map[string]any (int64 / float64 / string / []byte /
// nil, as sqlite3.Row yields), and a missing row is a typed nil map, so
// templates can dereference fields of an absent row exactly like Jinja's
// undefined-attribute behaviour.
type Store struct {
	DB        *sql.DB
	settings  *Settings
	masterKey []byte
}

// OpenStore opens settings.DBPath(). Like Python's db(), every connection
// gets busy_timeout 30 s, foreign_keys ON and WAL.
func OpenStore(s *Settings) (*Store, error) {
	db, err := sql.Open(sqlDriverFor(s.SchemaMode), storeDSN(s))
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(8)
	return &Store{DB: db, settings: s}, nil
}

func storeDSN(s *Settings) string {
	return "file:" + (&url.URL{Path: s.DBPath()}).EscapedPath() +
		"?_pragma=busy_timeout(30000)&_pragma=foreign_keys(1)&_pragma=journal_mode(WAL)"
}

func (st *Store) Close() error { return st.DB.Close() }

// OpenSingle opens a second handle on the same database with the same
// driver and pragmas but a single connection. Root's protected IDE job
// callers verify MaxOpenConnections == 1 before every call.
func (st *Store) OpenSingle() (*sql.DB, error) {
	db, err := sql.Open(sqlDriverFor(st.settings.SchemaMode), storeDSN(st.settings))
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if err := db.Ping(); err != nil {
		db.Close()
		return nil, err
	}
	return db, nil
}

// DBExists mirrors settings().db_path.is_file() (payments/login_security
// read nothing before the database exists).
func (st *Store) DBExists() bool {
	fi, err := os.Stat(st.settings.DBPath())
	return err == nil && fi.Mode().IsRegular()
}

func scanRows(rows *sql.Rows) ([]map[string]any, error) {
	defer rows.Close()
	cols, err := rows.Columns()
	if err != nil {
		return nil, err
	}
	var out []map[string]any
	for rows.Next() {
		vals := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			return nil, err
		}
		m := make(map[string]any, len(cols))
		for i, c := range cols {
			m[c] = vals[i]
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// Rows runs a query and returns every row.
func (st *Store) Rows(ctx context.Context, q string, args ...any) ([]map[string]any, error) {
	rows, err := st.DB.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	return scanRows(rows)
}

// Row returns the first row or a typed nil map.
func (st *Store) Row(ctx context.Context, q string, args ...any) (map[string]any, error) {
	rows, err := st.Rows(ctx, q, args...)
	if err != nil || len(rows) == 0 {
		return map[string]any(nil), err
	}
	return rows[0], nil
}

// Columns lists a table's columns (PRAGMA table_info); used to read
// optional columns (plans.name_en ...) without assuming a migration ran.
func (st *Store) Columns(ctx context.Context, table string) (map[string]bool, error) {
	rows, err := st.Rows(ctx, "SELECT name FROM pragma_table_info(?)", table)
	if err != nil {
		return nil, err
	}
	out := map[string]bool{}
	for _, r := range rows {
		out[pyStr(r["name"])] = true
	}
	return out, nil
}

func (st *Store) key() ([]byte, error) {
	if st.masterKey != nil {
		return st.masterKey, nil
	}
	k, err := readSecretFile(st.settings.MasterKeyPath(), 32)
	if err != nil {
		return nil, err
	}
	st.masterKey = k
	return k, nil
}

// Decrypt mirrors crypto.decrypt: AES-GCM, 12-byte nonce prefix,
// associated data "gateway-key".
func (st *Store) Decrypt(blob []byte) (string, error) {
	k, err := st.key()
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(k)
	if err != nil {
		return "", err
	}
	g, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	// Python's AESGCM errors, as str(e) shows them in enforce logs and
	// audit details: a nonce shorter than 8 bytes is a ValueError, any other
	// failure an InvalidTag (whose str() is empty).
	if len(blob) < 8 {
		return "", errors.New("Nonce must be between 8 and 128 bytes")
	}
	if len(blob) < 12 {
		return "", errors.New("")
	}
	pt, err := g.Open(nil, blob[:12], blob[12:], []byte("gateway-key"))
	if err != nil {
		return "", errors.New("")
	}
	return string(pt), nil
}

// Encrypt mirrors crypto.encrypt.
func (st *Store) Encrypt(plain string) ([]byte, error) {
	k, err := st.key()
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(k)
	if err != nil {
		return nil, err
	}
	g, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, 12)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return append(nonce, g.Seal(nil, nonce, []byte(plain), []byte("gateway-key"))...), nil
}

// KVGet mirrors db.kv_get: decrypted value, or ok=false when the key is
// missing or does not decrypt.
func (st *Store) KVGet(ctx context.Context, key string) (string, bool, error) {
	row, err := st.Row(ctx, "SELECT value FROM kv_store WHERE key=?", key)
	if err != nil {
		return "", false, err
	}
	if row == nil {
		return "", false, nil
	}
	var blob []byte
	switch v := row["value"].(type) {
	case []byte:
		blob = v
	case string:
		blob = []byte(v)
	default:
		return "", false, nil
	}
	s, err := st.Decrypt(blob)
	if err != nil {
		return "", false, nil
	}
	return s, true, nil
}

// KVSet mirrors db.kv_set.
func (st *Store) KVSet(ctx context.Context, key, value string, now int64) error {
	blob, err := st.Encrypt(value)
	if err != nil {
		return err
	}
	_, err = st.DB.ExecContext(ctx, "INSERT INTO kv_store (key, value, updated_at) VALUES (?,?,?)"+
		" ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at", key, blob, now)
	return err
}

// kvDefault returns the kv value or def (Python `kv_get(k) or def` /
// `value if value is not None else def` callers differ; see call sites).
func (st *Store) kvValue(ctx context.Context, key string) (string, bool) {
	if !st.DBExists() {
		return "", false
	}
	v, ok, err := st.KVGet(ctx, key)
	if err != nil {
		return "", false
	}
	return v, ok
}

// withTx runs fn inside BEGIN IMMEDIATE on one connection.
func (st *Store) withTx(ctx context.Context, fn func(conn *sql.Conn) error) error {
	conn, err := st.DB.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		return err
	}
	if err := fn(conn); err != nil {
		conn.ExecContext(context.Background(), "ROLLBACK")
		return err
	}
	_, err = conn.ExecContext(ctx, "COMMIT")
	return err
}

func connRow(ctx context.Context, conn *sql.Conn, q string, args ...any) (map[string]any, error) {
	rows, err := conn.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	out, err := scanRows(rows)
	if err != nil || len(out) == 0 {
		return map[string]any(nil), err
	}
	return out[0], nil
}

// Clock is injectable for golden replay.
type Clock func() time.Time

func (c Clock) unix() int64 { return c().Unix() }

func sqlInList(n int) string {
	return strings.TrimSuffix(strings.Repeat("?,", n), ",")
}

var _ = fmt.Sprintf
