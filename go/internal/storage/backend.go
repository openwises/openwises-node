package storage

import (
	"context"
	"database/sql"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"
	valkey "github.com/valkey-io/valkey-go"
)

// Backend selection for the central services. SQLite stays the default
// for every store, so a service started without the new flags behaves
// byte-for-byte as before. The flip is per store family:
//
//	--registry-store=postgres   connectivity registry on PostgreSQL
//	--accounts-store=postgres   accounts.db on PostgreSQL through the
//	                            SQLite-dialect driver storage/pgcompat
//	--ephemeral-store=valkey    portal sessions, tickets, attempts on
//	                            Valkey with TTLs
//
// Connection secrets never travel in argv: the PostgreSQL DSN is read
// from a private 0600 file (--pg-dsn-file) and the Valkey password, when
// one is needed, from OPENWISES_VALKEY_USERNAME / OPENWISES_VALKEY_PASSWORD
// (per-plane ACL users restricted to their own key prefix).

// DurableKind selects a durable-store backend.
type DurableKind string

// EphemeralKind selects the expirable-store backend.
type EphemeralKind string

const (
	DurableSQLite   DurableKind   = "sqlite"
	DurablePostgres DurableKind   = "postgres"
	EphemeralSQLite EphemeralKind = "sqlite"
	EphemeralValkey EphemeralKind = "valkey"
)

// Config is the storage selection of one central service.
type Config struct {
	Accounts  DurableKind
	Registry  DurableKind
	Ephemeral EphemeralKind
	// PostgresDSNFile is a private file holding the DSN.
	PostgresDSNFile string
	// RegistrySchema is the PG schema of the registry tables.
	RegistrySchema string
	// AccountsSchema is the PG schema of this plane's accounts tables
	// (empty: ow_customer_accounts / ow_admin_accounts by plane).
	AccountsSchema string
	// ValkeyAddr is host:port of the dedicated Valkey.
	ValkeyAddr string
	// ValkeyNamespace separates deployments sharing one Valkey.
	ValkeyNamespace string
}

// DefaultConfig is the no-behaviour-change selection.
func DefaultConfig() Config {
	return Config{Accounts: DurableSQLite, Registry: DurableSQLite, Ephemeral: EphemeralSQLite,
		RegistrySchema: "ow_registry", ValkeyNamespace: "openwises"}
}

// StorageEnv lists the environment variables that preset the storage
// flags (a systemd drop-in can switch backends without touching
// ExecStart; an explicit flag still wins).
var StorageEnv = map[string]string{
	"accounts-store": "OPENWISES_ACCOUNTS_STORE", "registry-store": "OPENWISES_REGISTRY_STORE",
	"ephemeral-store": "OPENWISES_EPHEMERAL_STORE", "pg-dsn-file": "OPENWISES_PG_DSN_FILE",
	"accounts-pg-schema": "OPENWISES_ACCOUNTS_PG_SCHEMA", "registry-pg-schema": "OPENWISES_REGISTRY_PG_SCHEMA",
	"valkey-addr": "OPENWISES_VALKEY_ADDR", "valkey-namespace": "OPENWISES_VALKEY_NAMESPACE",
}

// RegisterFlags binds the storage flags onto fs, defaulting to c, then
// to the OPENWISES_* environment presets.
func (c *Config) RegisterFlags(fs *flag.FlagSet) {
	*c = DefaultConfig()
	env := func(flagName string) (string, bool) {
		v, ok := os.LookupEnv(StorageEnv[flagName])
		return v, ok && v != ""
	}
	if v, ok := env("accounts-store"); ok {
		c.Accounts = DurableKind(v)
	}
	if v, ok := env("registry-store"); ok {
		c.Registry = DurableKind(v)
	}
	if v, ok := env("ephemeral-store"); ok {
		c.Ephemeral = EphemeralKind(v)
	}
	if v, ok := env("pg-dsn-file"); ok {
		c.PostgresDSNFile = v
	}
	if v, ok := env("accounts-pg-schema"); ok {
		c.AccountsSchema = v
	}
	if v, ok := env("registry-pg-schema"); ok {
		c.RegistrySchema = v
	}
	if v, ok := env("valkey-addr"); ok {
		c.ValkeyAddr = v
	}
	if v, ok := env("valkey-namespace"); ok {
		c.ValkeyNamespace = v
	}
	fs.Func("accounts-store", "accounts.db backend: sqlite (default) | postgres", func(v string) error {
		c.Accounts = DurableKind(v)
		return nil
	})
	fs.Func("registry-store", "registry.db backend: sqlite (default) | postgres", func(v string) error {
		c.Registry = DurableKind(v)
		return nil
	})
	fs.Func("ephemeral-store", "sessions/tickets/attempts backend: sqlite (default) | valkey", func(v string) error {
		c.Ephemeral = EphemeralKind(v)
		return nil
	})
	fs.StringVar(&c.PostgresDSNFile, "pg-dsn-file", c.PostgresDSNFile, "private (0600) file holding the PostgreSQL DSN")
	fs.StringVar(&c.AccountsSchema, "accounts-pg-schema", c.AccountsSchema, "PostgreSQL schema of the accounts tables (default by plane)")
	fs.StringVar(&c.RegistrySchema, "registry-pg-schema", c.RegistrySchema, "PostgreSQL schema of the registry tables")
	fs.StringVar(&c.ValkeyAddr, "valkey-addr", c.ValkeyAddr, "dedicated Valkey host:port (ephemeral-store=valkey)")
	fs.StringVar(&c.ValkeyNamespace, "valkey-namespace", c.ValkeyNamespace, "Valkey key namespace of this deployment")
}

var identPattern = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,62}$`)

// ValidIdentifier reports whether s is a plain lower-case SQL identifier
// (used for schema names that are interpolated into DDL).
func ValidIdentifier(s string) bool { return identPattern.MatchString(s) }

// Validate checks the selection. It never dials anything.
func (c Config) Validate() error {
	switch c.Accounts {
	case DurableSQLite:
	case DurablePostgres:
		if c.PostgresDSNFile == "" {
			return errors.New("storage: accounts-store=postgres requires --pg-dsn-file")
		}
		if c.AccountsSchema != "" && !ValidIdentifier(c.AccountsSchema) {
			return fmt.Errorf("storage: invalid accounts-pg-schema %q", c.AccountsSchema)
		}
	default:
		return fmt.Errorf("storage: unknown accounts-store %q", c.Accounts)
	}
	switch c.Registry {
	case DurableSQLite:
	case DurablePostgres:
		if c.PostgresDSNFile == "" {
			return errors.New("storage: registry-store=postgres requires --pg-dsn-file")
		}
		if !ValidIdentifier(c.RegistrySchema) {
			return fmt.Errorf("storage: invalid registry-pg-schema %q", c.RegistrySchema)
		}
	default:
		return fmt.Errorf("storage: unknown registry-store %q", c.Registry)
	}
	switch c.Ephemeral {
	case EphemeralSQLite:
	case EphemeralValkey:
		if c.ValkeyAddr == "" {
			return errors.New("storage: ephemeral-store=valkey requires --valkey-addr")
		}
		if !ValidIdentifier(c.ValkeyNamespace) {
			return fmt.Errorf("storage: invalid valkey-namespace %q", c.ValkeyNamespace)
		}
	default:
		return fmt.Errorf("storage: unknown ephemeral-store %q", c.Ephemeral)
	}
	return nil
}

// ReadDSNFile reads a DSN from a private file: regular, not a symlink,
// no group/other permission bits, at most 4 KiB, one line.
func ReadDSNFile(path string) (string, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return "", fmt.Errorf("storage: dsn file: %w", err)
	}
	if !info.Mode().IsRegular() {
		return "", errors.New("storage: dsn file must be a regular file")
	}
	if info.Mode().Perm()&0o077 != 0 {
		return "", errors.New("storage: dsn file must not be group/other accessible (chmod 600)")
	}
	if info.Size() > 4096 {
		return "", errors.New("storage: dsn file too large")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	dsn := strings.TrimSpace(string(raw))
	if dsn == "" || strings.ContainsAny(dsn, "\r\n\x00") {
		return "", errors.New("storage: dsn file must hold exactly one DSN line")
	}
	return dsn, nil
}

// OpenPostgresSQL opens a database/sql handle over pgx with search_path
// pinned to schema (empty = server default). Errors never echo the DSN.
func OpenPostgresSQL(ctx context.Context, dsn, schema string) (*sql.DB, error) {
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		return nil, errors.New("storage: postgres dsn does not parse")
	}
	if schema != "" {
		if !ValidIdentifier(schema) {
			return nil, fmt.Errorf("storage: invalid schema %q", schema)
		}
		if cfg.RuntimeParams == nil {
			cfg.RuntimeParams = map[string]string{}
		}
		cfg.RuntimeParams["search_path"] = schema
	}
	if cfg.ConnectTimeout == 0 {
		cfg.ConnectTimeout = 5 * time.Second
	}
	db := stdlib.OpenDB(*cfg)
	pctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := db.PingContext(pctx); err != nil {
		db.Close()
		return nil, fmt.Errorf("storage: postgres unreachable: %w", err)
	}
	return db, nil
}

// OpenValkey dials the dedicated single-node Valkey with bounded
// timeouts and verifies it with PING.
func OpenValkey(ctx context.Context, addr string) (valkey.Client, error) {
	client, err := valkey.NewClient(valkey.ClientOption{
		InitAddress:       []string{addr},
		Username:          os.Getenv("OPENWISES_VALKEY_USERNAME"), // per-plane ACL user
		Password:          os.Getenv("OPENWISES_VALKEY_PASSWORD"),
		DisableCache:      true,
		Dialer:            net.Dialer{Timeout: 3 * time.Second},
		ConnWriteTimeout:  3 * time.Second,
		BlockingPoolSize:  4,
		DisableRetry:      true,
		ForceSingleClient: true,
	})
	if err != nil {
		return nil, fmt.Errorf("storage: valkey dial: %w", err)
	}
	pctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := client.Do(pctx, client.B().Ping().Build()).Error(); err != nil {
		client.Close()
		return nil, fmt.Errorf("storage: valkey unreachable: %w", err)
	}
	return client, nil
}

// Rebind turns SQLite-style ? placeholders into PostgreSQL $n ones,
// leaving quoted strings and identifiers untouched. SQLite input is
// returned unchanged.
func Rebind(d Dialect, query string) string {
	if d != DialectPostgres {
		return query
	}
	var b strings.Builder
	n := 0
	var quote byte
	for i := 0; i < len(query); i++ {
		ch := query[i]
		if quote != 0 {
			b.WriteByte(ch)
			if ch == quote {
				quote = 0
			}
			continue
		}
		switch ch {
		case '\'', '"':
			quote = ch
			b.WriteByte(ch)
		case '?':
			n++
			fmt.Fprintf(&b, "$%d", n)
		default:
			b.WriteByte(ch)
		}
	}
	return b.String()
}

// IsConstraintViolation reports a uniqueness/foreign-key/check/not-null
// violation on either backend (SQLite result code 19, PostgreSQL SQLSTATE
// class 23) — Python sqlite3's IntegrityError class.
func IsConstraintViolation(err error) bool {
	var pg *pgconn.PgError
	if errors.As(err, &pg) {
		return strings.HasPrefix(pg.Code, "23")
	}
	type coder interface{ Code() int }
	var c coder
	if errors.As(err, &c) {
		return c.Code()&255 == 19
	}
	return false
}
