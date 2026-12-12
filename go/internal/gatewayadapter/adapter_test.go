package gatewayadapter

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"openwises/platform/internal/gateway"
	"openwises/platform/internal/usersdata"
)

// Copies of the instanceweb seam method sets (claude/go-instanceweb-20261108,
// usr_deps.go and adm_settings.go) with the aliased row types. A change on
// either side that breaks the contract fails to compile here.
type usrGateway interface {
	ListKeys(ctx context.Context) ([]KeyRow, error)
	FindKey(ctx context.Context, name string) (*KeyRow, error)
	NewSecret(ctx context.Context) (string, error)
	AddKey(ctx context.Context, name, secret string) (keyID, value string, err error)
	RemoveKey(ctx context.Context, keyID string) error
	SetLimits(ctx context.Context, keyID string, args [][]string) error
	SetModels(ctx context.Context, keyID string, patterns []string) error
	Usage(ctx context.Context, keyID string) ([]UsageRow, error)
	KeyUsageAll(ctx context.Context) ([]KeyUsage, error)
}

type admGatewayStats interface {
	Healthy(ctx context.Context) bool
	Providers(ctx context.Context) (string, error)
	UsageSummary(ctx context.Context, period string) (UsageSummary, error)
	UsageDaily(ctx context.Context, days int) ([]DailyRow, map[string]int64, error)
	KeyUsageAll(ctx context.Context) ([]KeyWindows, error)
}

var (
	_ usrGateway      = (*UserGateway)(nil)
	_ admGatewayStats = (*AdminStats)(nil)
)

// countingExec fails the test if the CLI executor is ever reached.
type countingExec struct {
	n   int
	out string
}

func (e *countingExec) Exec([]string, *string, time.Duration) (gateway.Result, error) {
	e.n++
	return gateway.Result{Stdout: e.out}, nil
}

var invalidLimits = []gateway.Limit{
	{Period: "day", Cost: gateway.Float(nanF())},
	{Period: "day", Cost: gateway.Str("inf")},
	{Period: "day", Cost: gateway.Str("-inf")},
	{Period: "day", Cost: gateway.Float(0.000001)},
	{Period: "day", Cost: gateway.Str("1e100")},
	{Period: "day", Tokens: gateway.Float(1.5)},
	{Period: "day", Tokens: gateway.Str("9223372036854775808")},
	{Period: "bad", Tokens: gateway.Int(10)},
	{Period: "day"},
}

func nanF() float64 { z := 0.0; return z / z }

var invalidArgs = [][]string{
	{"day", "--cost", "nan"}, {"day", "--cost", "inf"}, {"day", "--cost", "0.001"},
	{"day", "--tokens", "1.5"}, {"day", "--tokens", "0"}, {"day", "--tokens", "007"},
	{"month", "--tokens", "1"}, {"bad", "--tokens", "1"}, {"day"}, {"day", "--tokens"},
	{"day", "--tokens", "1", "--tokens", "2"}, {"day", "--off", "1"}, {"day", "--cost", "1.5", "--tokens", "1"},
	{"day", "--cost", "1e2"},
}

func TestInvalidLimitsNeverReachTheExecutor(t *testing.T) {
	ex := &countingExec{}
	c := &gateway.Client{Cmd: []string{"openwises-gateway"}, Timeout: time.Second, Exec: ex}
	ug := NewUserGateway(c, Options{})
	for _, bad := range invalidLimits {
		if err := c.SetLimits("kid", []gateway.Limit{{Period: "week", Tokens: gateway.Int(50)}, bad}); err == nil {
			t.Errorf("SetLimits accepted %+v", bad)
		}
		a := []string{"week", "--tokens", "50"}
		if args, err := bad.Args(); err == nil {
			t.Fatalf("fixture %+v is valid: %v", bad, args)
		}
		if err := ug.SetLimits(context.Background(), "kid", [][]string{a, {bad.Period, "--cost", "nan"}}); err == nil {
			t.Errorf("adapter accepted %+v", bad)
		}
	}
	for _, a := range invalidArgs {
		if err := ug.SetLimits(context.Background(), "kid", [][]string{{"week", "--tokens", "50"}, a}); err == nil {
			t.Errorf("adapter accepted args %q", a)
		}
		if err := c.SetLimitArgs("kid", [][]string{a}); err == nil {
			t.Errorf("SetLimitArgs accepted %q", a)
		}
	}
	six := [][]string{}
	for _, p := range []string{"1h", "2h", "3h", "4h", "5h", "6h"} {
		six = append(six, []string{p, "--tokens", "1"})
	}
	if err := ug.SetLimits(context.Background(), "kid", six); err == nil {
		t.Error("six limits accepted")
	}
	if err := ug.SetLimits(context.Background(), "kid", [][]string{{"day", "--tokens", "1"}, {"day", "--tokens", "2"}}); err == nil {
		t.Error("duplicate period accepted")
	}
	if ex.n != 0 {
		t.Fatalf("gateway CLI executor invoked %d times for invalid limits", ex.n)
	}
	// A valid list does reach the CLI (usage read, then the staged add).
	ex.out = "kid: no limit\n"
	if err := ug.SetLimits(context.Background(), "kid", [][]string{{"30d", "--tokens", "1000", "--cost", "1.50"}}); err != nil {
		t.Fatal(err)
	}
	if ex.n != 2 {
		t.Fatalf("valid limits: %d CLI calls, want 2", ex.n)
	}
}

func TestInvalidUserLimitsThroughWritersNeverReachTheExecutor(t *testing.T) {
	db, err := sql.Open("sqlite", "file:"+filepath.Join(t.TempDir(), "p.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, q := range []string{
		"CREATE TABLE plans (id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL, duration_days INTEGER NOT NULL, win5h_tokens INTEGER, win5h_cost REAL, week_tokens INTEGER, week_cost REAL, month_tokens INTEGER, month_cost REAL, day_tokens INTEGER, day_cost REAL, concurrency INTEGER, models TEXT NOT NULL DEFAULT '', ssh_access INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL)",
		"CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, email TEXT NOT NULL DEFAULT '', status TEXT NOT NULL, plan_id INTEGER, expires_at INTEGER, reason TEXT NOT NULL DEFAULT '', ugroup TEXT NOT NULL DEFAULT 'all', win5h_tokens INTEGER, win5h_cost REAL, day_tokens INTEGER, day_cost REAL, week_tokens INTEGER, week_cost REAL, month_tokens INTEGER, month_cost REAL, concurrency INTEGER, created_at INTEGER NOT NULL)",
		"CREATE TABLE gateway_keys (user_id INTEGER PRIMARY KEY, key_name TEXT UNIQUE NOT NULL, key_id TEXT, secret_enc BLOB NOT NULL, shown INTEGER NOT NULL DEFAULT 0, updated_at INTEGER NOT NULL)",
		"CREATE TABLE audit_log (id INTEGER PRIMARY KEY, actor TEXT NOT NULL, action TEXT NOT NULL, target TEXT NOT NULL DEFAULT '', detail TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL)",
		"INSERT INTO plans(id,name,duration_days,week_tokens,models,created_at) VALUES(1,'P',30,500,'claude/*',1)",
		"INSERT INTO users(id,username,status,plan_id,expires_at,created_at) VALUES(1,'u','active',1,4000000000,1)",
		"INSERT INTO gateway_keys(user_id,key_name,key_id,secret_enc,updated_at) VALUES(1,'u','kid','x',1)",
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	ex := &countingExec{}
	c := &gateway.Client{Cmd: []string{"openwises-gateway"}, Timeout: time.Second, Exec: ex}
	w := NewWriters(&usersdata.Store{DB: db}, c, Options{})
	for _, f := range []map[string]string{
		{"day_cost": "nan"}, {"day_cost": "inf"}, {"day_cost": "-inf"}, {"day_cost": "1e9999"}, {"day_cost": "garbage"},
		{"day_cost": "0.001"}, {"day_tokens": "1.5"}, {"day_tokens": "9223372036854775808"}, {"week_cost": "1e100"},
		{"day_tokens": "1.0000000000000000000000000000000001"}, {"concurrency": "x"},
	} {
		if err := w.SetUserLimits(context.Background(), 1, f, "admin"); !usersdata.IsUserError(err) {
			t.Errorf("%v: %v", f, err)
		}
	}
	if ex.n != 0 {
		t.Fatalf("gateway CLI executor invoked %d times for invalid user limits", ex.n)
	}
	var n int
	_ = db.QueryRow("SELECT COUNT(*) FROM audit_log").Scan(&n)
	if n != 0 {
		t.Fatalf("%d audit rows written for rejected limits", n)
	}
}
