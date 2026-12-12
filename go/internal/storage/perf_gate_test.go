package storage

// Driver performance gate, Go side (migration plan section 2.3).
//
// Env-gated: skipped unless OPENWISES_PERF_GATE=1, so the normal test
// suite never pays for it. Drives the REAL repositories through the
// same workloads as go/fixtures/perf_gate.py (the Python baseline):
// file-backed databases, 1 warmup round + 5 measured rounds, per-round
// write transactions/second written as JSON to OPENWISES_PERF_OUT.
// go/fixtures/run_perf_gate.sh runs both sides and merges the result.
//
//	admission  SQLiteAdmissionRepo.Create + Transition (CAS update +
//	           event insert per operation)
//	desktop    identity.Store.Limit (one rate-limit write transaction
//	           per call)

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"openwises/platform/internal/identity"
)

const (
	perfAdmissionPerRound = 400
	perfDesktopPerRound   = 1000
	perfWarmupRounds      = 1
	perfMeasuredRounds    = 5
)

type perfResults struct {
	Implementation string    `json:"implementation"`
	AdmissionTPS   []float64 `json:"admission_tps"`
	DesktopTPS     []float64 `json:"desktop_tps"`
	Workload       struct {
		AdmissionOpsPerRound int `json:"admission_ops_per_round"`
		DesktopOpsPerRound   int `json:"desktop_ops_per_round"`
		WarmupRounds         int `json:"warmup_rounds"`
		MeasuredRounds       int `json:"measured_rounds"`
	} `json:"workload"`
}

func TestPerfGate(t *testing.T) {
	if os.Getenv("OPENWISES_PERF_GATE") != "1" {
		t.Skip("perf gate only runs with OPENWISES_PERF_GATE=1 (see go/fixtures/run_perf_gate.sh)")
	}
	ctx := context.Background()
	results := perfResults{Implementation: "go (" + AdmissionDriverLabel + ")"}
	results.Workload.AdmissionOpsPerRound = 2 * perfAdmissionPerRound
	results.Workload.DesktopOpsPerRound = perfDesktopPerRound
	results.Workload.WarmupRounds = perfWarmupRounds
	results.Workload.MeasuredRounds = perfMeasuredRounds

	// ---- admission family: real repository over the ACKed V2 DDL ----
	repo := NewCenterAdmissionRepo(newAdmissionDB(t, "center"))
	for rnd := 0; rnd < perfWarmupRounds+perfMeasuredRounds; rnd++ {
		start := time.Now()
		for i := 0; i < perfAdmissionPerRound; i++ {
			rec := centerRecord()
			rec.ReservationID = fmt.Sprintf("res-perf-%d-%d", rnd, i)
			rec.OrderID = fmt.Sprintf("ord-perf-%d-%d", rnd, i)
			rec.InstanceID = fmt.Sprintf("inst-perf-%d-%d", rnd, i)
			rec.LocalUserID = fmt.Sprintf("user-perf-%d-%d", rnd, i)
			ev := firstEvent()
			ev.EventID = fmt.Sprintf("evt-perf-%d-%d-a", rnd, i)
			if _, err := repo.Create(ctx, rec, ev); err != nil {
				t.Fatalf("create %d/%d: %v", rnd, i, err)
			}
			ev2 := firstEvent()
			ev2.EventID = fmt.Sprintf("evt-perf-%d-%d-b", rnd, i)
			ev2.Kind = "transition"
			ev2.Created = fixtureNow + 60
			if _, err := repo.Transition(ctx, rec.ReservationID, 1, ev2,
				func(rec *AdmissionRecord) error {
					rec.State = "creating"
					rec.ProviderSeen = 1
					return nil
				}); err != nil {
				t.Fatalf("transition %d/%d: %v", rnd, i, err)
			}
		}
		if rnd >= perfWarmupRounds {
			results.AdmissionTPS = append(results.AdmissionTPS,
				2*perfAdmissionPerRound/time.Since(start).Seconds())
		}
	}

	// ---- desktop family: real identity store rate limiter ----
	path := filepath.Join(t.TempDir(), "identity.db")
	factory := func() (*sql.DB, error) {
		return sql.Open("sqlite",
			"file:"+path+"?_pragma=busy_timeout(10000)&_pragma=foreign_keys(1)")
	}
	consent := false
	store, err := identity.NewStore(identity.StoreConfig{
		DB:  factory,
		Now: func() int64 { return fixtureNow },
		LoadAccount: func(c *identity.Conn, uid any) (*identity.Account, error) {
			return nil, nil
		},
		Audit: func(c *identity.Conn, kind, device string, userID any) error {
			return nil
		},
		Origin:             "https://perf.example.invalid",
		SiteID:             "6d7b5f68-69d2-4d27-bb39-2d105a2143ca",
		RateKey:            bytes.Repeat([]byte("k"), 32),
		RequireSiteConsent: &consent,
		Profile:            identity.DesktopProfile,
		SharedHandle:       true, // one long-lived handle, as the stores are wired
	})
	if err != nil {
		t.Fatalf("identity store: %v", err)
	}
	if err := store.Initialize(); err != nil {
		t.Fatalf("identity initialize: %v", err)
	}
	for rnd := 0; rnd < perfWarmupRounds+perfMeasuredRounds; rnd++ {
		start := time.Now()
		for i := 0; i < perfDesktopPerRound; i++ {
			// Errors (e.g. slow_down) still performed their write;
			// peers rotate over 500 buckets so they should not occur.
			_ = store.Limit("authorize", fmt.Sprintf("198.51.100.%d", i%500))
		}
		if rnd >= perfWarmupRounds {
			results.DesktopTPS = append(results.DesktopTPS,
				perfDesktopPerRound/time.Since(start).Seconds())
		}
	}

	out := os.Getenv("OPENWISES_PERF_OUT")
	if out == "" {
		out = filepath.Join("..", "..", "fixtures", "perf", "go_results.json")
	}
	raw, err := json.MarshalIndent(results, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(out), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(out, append(raw, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Logf("perf gate go side: admission tps %v, desktop tps %v -> %s",
		results.AdmissionTPS, results.DesktopTPS, out)
}
