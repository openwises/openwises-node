package pgmigrate

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/jackc/pgx/v5/pgxpool"

	"openwises/platform/internal/storage"
)

// Exit codes shared by both commands.
const (
	ExitOK          = 0
	ExitDifferences = 1 // dbverify: unexplained differences found
	ExitUsage       = 2
	ExitFailure     = 3
)

type common struct {
	sqlite, db, schema, dsnFile string
}

func (c *common) bind(fs *flag.FlagSet) {
	fs.StringVar(&c.sqlite, "sqlite", "", "source SQLite file (use a COPY, never the live file)")
	fs.StringVar(&c.db, "db", "", "catalog database of the source: accounts | registry")
	fs.StringVar(&c.schema, "schema", "", "target PostgreSQL schema (e.g. ow_customer_accounts)")
	fs.StringVar(&c.dsnFile, "pg-dsn-file", "", "private (0600) file holding the PostgreSQL DSN (or env OPENWISES_PG_DSN)")
}

func (c *common) open(ctx context.Context, stderr io.Writer) (*pgxpool.Pool, storage.Database, int) {
	db, ok := storage.ParseDatabase(c.db)
	if !ok || c.sqlite == "" || !storage.ValidIdentifier(c.schema) {
		fmt.Fprintln(stderr, "--sqlite, --db (accounts|registry) and a plain --schema are required")
		return nil, "", ExitUsage
	}
	dsn := os.Getenv("OPENWISES_PG_DSN")
	if c.dsnFile != "" {
		var err error
		if dsn, err = storage.ReadDSNFile(c.dsnFile); err != nil {
			fmt.Fprintln(stderr, err)
			return nil, "", ExitUsage
		}
	}
	if dsn == "" {
		fmt.Fprintln(stderr, "PostgreSQL DSN required: --pg-dsn-file or OPENWISES_PG_DSN")
		return nil, "", ExitUsage
	}
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		fmt.Fprintln(stderr, "postgres: dsn does not parse")
		return nil, "", ExitUsage
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		fmt.Fprintln(stderr, "postgres unreachable:", err)
		return nil, "", ExitFailure
	}
	return pool, db, ExitOK
}

// MigrateMain is cmd/migrate-pg.
func MigrateMain(argv []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("migrate-pg", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var c common
	c.bind(fs)
	batch := fs.Int("batch", 500, "rows per committed batch")
	maxBatches := fs.Int("max-batches", 0, "stop after N committed batches (0 = all; resume by rerunning)")
	if err := fs.Parse(argv); err != nil {
		return ExitUsage
	}
	ctx := context.Background()
	pool, db, code := c.open(ctx, stderr)
	if code != ExitOK {
		return code
	}
	defer pool.Close()
	src, err := OpenSQLiteReadOnly(c.sqlite)
	if err != nil {
		fmt.Fprintln(stderr, "source:", err)
		return ExitFailure
	}
	defer src.Close()
	rep, err := Migrate(ctx, src, pool, Options{DB: db, Schema: c.schema, BatchSize: *batch, MaxBatches: *maxBatches, Log: stdout})
	if err != nil {
		fmt.Fprintln(stderr, err)
		if errors.Is(err, ErrUnknownTables) {
			return ExitUsage
		}
		return ExitFailure
	}
	if rep.Interrupted {
		fmt.Fprintln(stdout, "STOPPED after --max-batches; rerun to resume")
		return ExitOK
	}
	fmt.Fprintf(stdout, "migrate-pg: done db=%s schema=%s source_fingerprint=%s; run dbverify next\n", db, c.schema, rep.Fingerprint[:16])
	return ExitOK
}

// VerifyMain is cmd/dbverify.
func VerifyMain(argv []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("dbverify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var c common
	c.bind(fs)
	jsonOut := fs.String("json", "", "also write the full report as JSON to this path")
	if err := fs.Parse(argv); err != nil {
		return ExitUsage
	}
	ctx := context.Background()
	pool, db, code := c.open(ctx, stderr)
	if code != ExitOK {
		return code
	}
	defer pool.Close()
	src, err := OpenSQLiteReadOnly(c.sqlite)
	if err != nil {
		fmt.Fprintln(stderr, "source:", err)
		return ExitFailure
	}
	defer src.Close()
	rep, err := Verify(ctx, src, pool, db, c.schema)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return ExitFailure
	}
	for _, t := range rep.Tables {
		fmt.Fprintf(stdout, "%-44s %-9s source=%d target=%d missing=%d extra=%d changed=%d\n", t.Table, t.Class, t.SourceRows, t.TargetRows, t.Missing, t.Extra, t.Changed)
	}
	for _, d := range rep.Diffs {
		tag := "UNEXPLAINED"
		if d.Explained {
			tag = "explained"
		}
		fmt.Fprintf(stdout, "%-11s %-44s %-22s %s\n", tag, d.Table, d.Kind, d.Detail)
	}
	if *jsonOut != "" {
		raw, _ := json.MarshalIndent(rep, "", " ")
		if err := os.WriteFile(*jsonOut, append(raw, '\n'), 0o600); err != nil {
			fmt.Fprintln(stderr, err)
			return ExitFailure
		}
	}
	fmt.Fprintf(stdout, "dbverify: db=%s schema=%s tables=%d unexplained=%d\n", db, c.schema, len(rep.Tables), rep.Unexplained)
	if rep.Unexplained > 0 {
		return ExitDifferences
	}
	return ExitOK
}
