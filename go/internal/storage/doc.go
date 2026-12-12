// Package storage holds the Go storage adapters for the platform
// migration (2026-11-04 decision):
//
//   - center side: PostgreSQL + Valkey (original issue #35 scope, now with
//     the Go rewrite). Valkey only carries expirable data (sessions, rate
//     limits, one-time tokens, and the other three uses pinned in the
//     migration plan section 2.1); recovery must not revive old sessions.
//   - user side: SQLite by default, plus the external-database interface
//     from issue #36; the platform PG adapter is never injected into
//     customer installs.
//
// Status (migration slice 4, M1 storage layer):
//
//   - schema.go: the shared logical-schema model, a parser for the ACKed
//     operator-admission DDL V2 text, and per-dialect DDL generation.
//     Schema equivalence between SQLite and PostgreSQL is asserted on the
//     parsed model, never eyeballed.
//
//   - admission.go: the admission repository contract (CAS update plus
//     same-transaction event append; events exposed only as Append/List)
//     with an isolated SQLite implementation for both roles (center and
//     constructor-pinned instance). Fixture/test grade only: nothing here
//     is wired into any HTTP or startup path, and no production table is
//     created by this package.
//
//   - ephemeral.go / valkey_adapter.go: the Valkey-side primitives
//     (opaque-id sessions, rate-limit counters, one-time tokens) behind
//     one interface, with an in-memory fake for contract tests and the
//     official valkey-go client adapter behind the same interface. The
//     adapter is compile-verified only: xt has no Valkey instance owned
//     by this migration line (the 6379 listener there is an unrelated
//     docker-published port and was not touched), so live verification
//     waits for a dedicated instance. The wises production Valkey is
//     never connected to from this line.
//
//   - postgres.go: pgx/v5 pool scaffolding for the center side. No test
//     connects anywhere; PG equivalence in this slice is text/model
//     level only, per the M1 gate.
//
//   - catalog.go (P3 storage step, 2026-11-08): the closed inventory of
//     every central SQLite table with its end-state class (durable ->
//     PostgreSQL, expirable -> Valkey, never migrated).
//
//   - backend.go: per-store backend selection (--accounts-store,
//     --registry-store, --ephemeral-store; SQLite default), private DSN
//     files, pgx database/sql handles, bounded Valkey dialing.
//
//   - pgmigrate/: schema derivation from the live SQLite source,
//     resumable idempotent copy (cmd/migrate-pg) and row-by-row
//     verification (cmd/dbverify). Runbook:
//     docs/go-pg-valkey-flip-runbook.md.
//
// The SQLite-backed licensing journal and authority stores still live in
// internal/licensing (journal.go, authority.go); they predate this
// package and keep their pinned byte-level behaviour.
package storage
