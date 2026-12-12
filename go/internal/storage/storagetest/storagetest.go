// Package storagetest holds helpers shared by package test suites that
// run on both durable backends.
package storagetest

import (
	"os"
	"testing"
)

// AccountsOnPostgres reports whether this test run puts accounts stores
// on PostgreSQL (OPENWISES_TEST_ACCOUNTS_PG_DSN, see portal.Open).
func AccountsOnPostgres() bool { return os.Getenv("OPENWISES_TEST_ACCOUNTS_PG_DSN") != "" }

// SQLiteOnly skips a test that exercises an SQLite-file-specific
// property (temp-schema shadowing, WAL snapshots, triggers used as
// fault injectors, direct file access) when the run is on PostgreSQL.
// reason must say why the property has no PostgreSQL counterpart or
// where the PostgreSQL side is covered instead.
func SQLiteOnly(t testing.TB, reason string) {
	t.Helper()
	if AccountsOnPostgres() {
		t.Skip("SQLite-only: " + reason)
	}
}
