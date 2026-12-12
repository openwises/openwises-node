package liveentry

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"openwises/platform/internal/identity"
	"openwises/platform/internal/storage/pgcompat"
)

// F1 app-integration A: the single source of the center instance
// store's target identity. buildHub and the explicit rotation-schema
// command (cmd/rotation-schema) both derive the store from
// instanceStoreConfig, so the command can only ever address the very
// database, issuer, site and InstanceProfile the live hub serves.

// accountsDSN is the customer accounts database the hub instance
// store lives in. mode is "" for the hub (read-write, created by the
// portal), "ro" for a read-only check, "rw" for an explicit apply
// that must never create a missing file.
func accountsDSN(stateRoot, mode string) string {
	dsn := "file:" + filepath.Join(stateRoot, "accounts.db") + "?_pragma=busy_timeout(10000)"
	if mode != "" {
		dsn += "&mode=" + mode
	}
	return dsn
}

// instanceStoreConfig is the hub instance store configuration minus
// the account loader and audit sink (request-path concerns that
// buildHub adds; schema check/apply and prune never use them).
func instanceStoreConfig(db func() (*sql.DB, error), now func() int64, cfg *RuntimeConfig) identity.StoreConfig {
	consent := true
	return identity.StoreConfig{
		DB:     db,
		Now:    now,
		Origin: cfg.Origin, SiteID: cfg.SiteID, RateKey: cfg.RateKey,
		RequireSiteConsent: &consent, Profile: identity.InstanceProfile,
	}
}

// OpenInstanceRotationStorePostgres is OpenInstanceRotationStore for an
// accounts store on PostgreSQL (--accounts-store=postgres): the schema
// must already exist (migrated or created by the services); readOnly
// opens read-only sessions so the plan cannot write.
func OpenInstanceRotationStorePostgres(dsn, schema string, cfg *RuntimeConfig, readOnly bool) (*identity.Store, error) {
	if cfg == nil {
		return nil, fmt.Errorf("runtime config required")
	}
	newConn := pgcompat.NewConnector
	if readOnly {
		newConn = pgcompat.NewReadOnlyConnector
	}
	c, err := newConn(dsn, schema)
	if err != nil {
		return nil, err
	}
	// probe read-only: a writable connector would bootstrap (create)
	// the schema, and a missing store must be refused, never created
	pc, err := pgcompat.NewReadOnlyConnector(dsn, schema)
	if err != nil {
		return nil, err
	}
	probe := sql.OpenDB(pc)
	defer probe.Close()
	var n int
	if err := probe.QueryRow(`SELECT count(*) FROM information_schema.tables WHERE table_schema=$1 AND table_name='_ow_schema'`, schema).Scan(&n); err != nil || n != 1 {
		return nil, fmt.Errorf("existing customer accounts database required (PostgreSQL schema %s not migrated)", schema)
	}
	return identity.NewStore(instanceStoreConfig(
		func() (*sql.DB, error) { return sql.OpenDB(c), nil },
		func() int64 { return time.Now().Unix() }, cfg))
}

// OpenInstanceRotationStore builds the hub's InstanceProfile store over
// <stateRoot>/accounts.db for the explicit rotation-schema command. It
// never creates the database: a missing or non-regular file is
// refused. readOnly opens the file with mode=ro (no write possible);
// otherwise mode=rw (still no create).
func OpenInstanceRotationStore(stateRoot string, cfg *RuntimeConfig, readOnly bool) (*identity.Store, error) {
	if cfg == nil {
		return nil, fmt.Errorf("runtime config required")
	}
	info, err := os.Lstat(filepath.Join(stateRoot, "accounts.db"))
	if err != nil || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("existing customer accounts database required")
	}
	mode := "rw"
	if readOnly {
		mode = "ro"
	}
	dsn := accountsDSN(stateRoot, mode)
	return identity.NewStore(instanceStoreConfig(
		func() (*sql.DB, error) { return sql.Open("sqlite", dsn) },
		func() int64 { return time.Now().Unix() }, cfg))
}
