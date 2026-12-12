package storage

import (
	"context"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5/pgxpool"
)

// Center-side PostgreSQL scaffolding (pgx/v5, the plan's pinned
// driver). This slice asserts PG equivalence at the text/model level
// only and never connects anywhere: the pool constructor is lazy, and
// the center implementation of the repository contracts lands with the
// center slice on top of these helpers.

// OpenPostgresPool builds a lazy connection pool for dsn. No connection
// is made until the first query.
func OpenPostgresPool(ctx context.Context, dsn string) (*pgxpool.Pool, error) {
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("storage: postgres config: %w", err)
	}
	return pgxpool.NewWithConfig(ctx, cfg)
}

// ApplyPostgresDDL executes DDL text statement by statement (used by
// future center-side schema initialization against the ACKed texts; the
// M1 gate itself runs no production DDL).
func ApplyPostgresDDL(ctx context.Context, pool *pgxpool.Pool, ddlText string) error {
	for _, stmt := range splitStatements(ddlText) {
		if strings.TrimSpace(stmt) == "" {
			continue
		}
		if _, err := pool.Exec(ctx, stmt); err != nil {
			return fmt.Errorf("storage: postgres ddl: %w", err)
		}
	}
	return nil
}
