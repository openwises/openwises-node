package ops

import (
	"context"
	"database/sql"
	"errors"
	"math"
	"strings"
	"testing"
	"time"

	_ "modernc.org/sqlite"
)

type usageReadFunc func(context.Context, string) ([]UsageWindow, error)

func (f usageReadFunc) Usage(ctx context.Context, key string) ([]UsageWindow, error) {
	return f(ctx, key)
}
func usageInt(v int64) *int64       { return &v }
func usageFloat(v float64) *float64 { return &v }
func observedUsage() []UsageWindow {
	return []UsageWindow{{Period: "5h", TokensUsed: usageInt(10), CostUsed: usageFloat(1.25)}, {Window: "7d", TokensUsed: usageInt(20), CostUsed: usageFloat(0)}}
}
func usageFixture(t *testing.T) (*sql.DB, *UsageRecorder) {
	t.Helper()
	db, e := sql.Open("sqlite", ":memory:")
	if e != nil {
		t.Fatal(e)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { db.Close() })
	_, e = db.Exec(`CREATE TABLE users(id INTEGER PRIMARY KEY,status TEXT);CREATE TABLE gateway_keys(user_id INTEGER PRIMARY KEY,key_id TEXT);CREATE TABLE usage_snapshots(user_id INTEGER,window TEXT,tokens_used INTEGER NOT NULL,cost_used REAL NOT NULL,recorded_at INTEGER);INSERT INTO users VALUES(1,'active');INSERT INTO gateway_keys VALUES(1,'key1');`)
	if e != nil {
		t.Fatal(e)
	}
	r := &UsageRecorder{DB: db, Now: func() time.Time { return time.Unix(10000, 0) }}
	return db, r
}
func usageCount(t *testing.T, db *sql.DB) int {
	t.Helper()
	var n int
	if e := db.QueryRow(`SELECT COUNT(*) FROM usage_snapshots`).Scan(&n); e != nil {
		t.Fatal(e)
	}
	return n
}

func TestUsageSnapshotHourlyForceAndIsolatedFailures(t *testing.T) {
	db, r := usageFixture(t)
	if _, e := db.Exec(`INSERT INTO users VALUES(2,'active'),(3,'suspended'),(4,'active');INSERT INTO gateway_keys VALUES(2,'key2'),(3,'key3'),(4,NULL);`); e != nil {
		t.Fatal(e)
	}
	var seen []string
	r.Gateway = usageReadFunc(func(_ context.Context, key string) ([]UsageWindow, error) {
		seen = append(seen, key)
		if key == "key1" {
			return nil, errors.New("private-provider-response-not-for-output")
		}
		if key != "key2" {
			t.Fatal("queried wrong/inactive/null-key account")
		}
		return observedUsage(), nil
	})
	out, e := r.SnapshotUsage(context.Background(), false)
	if e != nil || len(out) != 2 {
		t.Fatal(e, out)
	}
	if out[0].Err != ErrUsageRead || strings.Contains(out[0].Err.Error(), "private-provider-response") || out[1].Result.RowsWritten != 2 || out[1].Err != nil {
		t.Fatal("failure did not stay isolated", out)
	}
	if usageCount(t, db) != 2 || strings.Join(seen, ",") != "key1,key2" {
		t.Fatal("wrong own-key reads", seen)
	}
	var label string
	var cost float64
	if e = db.QueryRow(`SELECT window,cost_used FROM usage_snapshots WHERE window='7d'`).Scan(&label, &cost); e != nil || label != "7d" || cost != 0 {
		t.Fatal("explicit observed zero/fallback window lost", e)
	}
	seen = nil
	out, e = r.SnapshotUsage(context.Background(), false)
	if e != nil || !out[1].Result.Skipped || strings.Join(seen, ",") != "key1" || usageCount(t, db) != 2 {
		t.Fatal("hourly limit ignored", e, out, seen)
	}
	seen = nil
	out, e = r.SnapshotUsage(context.Background(), true)
	if e != nil || out[1].Result.RowsWritten != 2 || strings.Join(seen, ",") != "key1,key2" || usageCount(t, db) != 4 {
		t.Fatal("explicit forced snapshot failed", e, out)
	}
}

func TestUsageSnapshotUnknownBindingAndAtomicity(t *testing.T) {
	for _, kind := range []string{"unknown-cost", "unknown-tokens", "nan", "empty", "rotated", "suspended", "overlap", "insert-fails"} {
		t.Run(kind, func(t *testing.T) {
			db, r := usageFixture(t)
			want := ErrUsageIncomplete
			count := 0
			if kind == "insert-fails" {
				_, e := db.Exec(`CREATE TRIGGER reject_usage BEFORE INSERT ON usage_snapshots WHEN NEW.window='7d' BEGIN SELECT RAISE(ABORT,'synthetic second-window failure'); END;`)
				if e != nil {
					t.Fatal(e)
				}
				want = ErrUsageStore
			}
			r.Gateway = usageReadFunc(func(_ context.Context, key string) ([]UsageWindow, error) {
				if key != "key1" {
					t.Fatal("wrong key")
				}
				v := observedUsage()
				switch kind {
				case "unknown-cost":
					v[0].CostUsed = nil
				case "unknown-tokens":
					v[0].TokensUsed = nil
				case "nan":
					v[0].CostUsed = usageFloat(math.NaN())
				case "empty":
					v = nil
				case "rotated":
					if _, e := db.Exec(`UPDATE gateway_keys SET key_id='replacement'`); e != nil {
						t.Fatal(e)
					}
					want = ErrUsageBinding
				case "suspended":
					if _, e := db.Exec(`UPDATE users SET status='suspended'`); e != nil {
						t.Fatal(e)
					}
					want = ErrUsageBinding
				case "overlap":
					if _, e := db.Exec(`INSERT INTO usage_snapshots VALUES(1,'other-recorder',1,0.25,10000)`); e != nil {
						t.Fatal(e)
					}
					want = nil
					count = 1
				}
				return v, nil
			})
			out, e := r.SnapshotUsage(context.Background(), false)
			if e != nil || len(out) != 1 || !errors.Is(out[0].Err, want) {
				t.Fatal(e, out, want)
			}
			if out[0].Result.RowsWritten != 0 || out[0].Result.OutcomeUnknown || usageCount(t, db) != count {
				t.Fatal("unknown/changed/partial rows adopted", out)
			}
			if kind == "overlap" && !out[0].Result.Skipped {
				t.Fatal("fresh competing snapshot not respected")
			}
		})
	}
}

func TestUsageSnapshotRechecksBeforeNextGatewayRead(t *testing.T) {
	db, r := usageFixture(t)
	if _, e := db.Exec(`INSERT INTO users VALUES(2,'active');INSERT INTO gateway_keys VALUES(2,'old-key2');`); e != nil {
		t.Fatal(e)
	}
	reads := 0
	r.Gateway = usageReadFunc(func(_ context.Context, key string) ([]UsageWindow, error) {
		reads++
		if key != "key1" {
			t.Fatal("stale key was sent to gateway")
		}
		if _, e := db.Exec(`UPDATE gateway_keys SET key_id='new-key2' WHERE user_id=2`); e != nil {
			t.Fatal(e)
		}
		return observedUsage(), nil
	})
	out, e := r.SnapshotUsage(context.Background(), false)
	if e != nil || len(out) != 2 || reads != 1 || out[0].Result.RowsWritten != 2 || out[1].Err != ErrUsageBinding || usageCount(t, db) != 2 {
		t.Fatal("prefetch binding not rechecked", e, out, reads)
	}
	if _, e = (&UsageRecorder{DB: db}).SnapshotUsage(context.Background(), false); e != ErrUnavailable {
		t.Fatal("missing adapter claimed success", e)
	}
}
