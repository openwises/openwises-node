// telemetry.go ports agent_telemetry.AgentTelemetry: the agent's own
// SQLite file (never heartbeat.sqlite). Only counts, states, error
// categories and durations are ever stored; exception text, payloads,
// addresses and credentials never land here.
package agent

import (
	"database/sql"
	"fmt"
	"os"
	"sync"
	"time"

	_ "modernc.org/sqlite"
)

// Telemetry is the agent telemetry store.
type Telemetry struct {
	mu    sync.Mutex
	db    *sql.DB
	clock func() float64
}

// NewTelemetry opens (creating) the telemetry database and its tables.
func NewTelemetry(path string, clock func() float64) (*Telemetry, error) {
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if clock == nil {
		clock = func() float64 { return float64(time.Now().UnixNano()) / 1e9 }
	}
	t := &Telemetry{db: db, clock: clock}
	_, err = db.Exec(`CREATE TABLE IF NOT EXISTS counters(
		key TEXT PRIMARY KEY, value INTEGER NOT NULL DEFAULT 0)`)
	if err != nil {
		return nil, err
	}
	_, err = db.Exec(`CREATE TABLE IF NOT EXISTS status(
		key TEXT PRIMARY KEY, value TEXT NOT NULL)`)
	if err != nil {
		return nil, err
	}
	_, err = db.Exec(`CREATE TABLE IF NOT EXISTS steps(
		step TEXT PRIMARY KEY, last_ms REAL NOT NULL,
		count INTEGER NOT NULL DEFAULT 0, total_ms REAL NOT NULL DEFAULT 0)`)
	if err != nil {
		return nil, err
	}
	return t, nil
}

func (t *Telemetry) bumpCounter(key string) {
	_, _ = t.db.Exec(`INSERT INTO counters(key, value) VALUES(?, 1)
		ON CONFLICT(key) DO UPDATE SET value = value + 1`, key)
}

func (t *Telemetry) setStatus(key, value string) {
	_, _ = t.db.Exec(`INSERT INTO status(key, value) VALUES(?, ?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value`, key, value)
}

// RecordHeartbeat ports record_heartbeat: accepted/failed counters,
// always the heartbeat_state and updated_at stamps.
func (t *Telemetry) RecordHeartbeat(state string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	switch state {
	case "accepted":
		t.bumpCounter("heartbeat_accepted")
	case "failed":
		t.bumpCounter("heartbeat_failed")
	}
	t.setStatus("heartbeat_state", state)
	t.setStatus("updated_at", fmt.Sprintf("%d", int64(t.clock())))
}

// RecordReporter ports record_reporter: the reporter state, the error
// category when one is given, and updated_at. An empty category is a
// successful reporter/connector step: it clears last_error_category and
// stamps last_ok_at, so status never shows an error that already healed
// (the Python store kept the last category forever).
func (t *Telemetry) RecordReporter(state string, errorCategory string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.setStatus("reporter_state", state)
	if errorCategory != "" {
		t.setStatus("last_error_category", errorCategory)
	} else {
		_, _ = t.db.Exec(`DELETE FROM status WHERE key = 'last_error_category'`)
		t.setStatus("last_ok_at", fmt.Sprintf("%d", int64(t.clock())))
	}
	t.setStatus("updated_at", fmt.Sprintf("%d", int64(t.clock())))
}

// RecordRefusal stores the center's refusal of a network step: the
// step ("report"/"connector"), the fixed refusal code, and the time the
// current refusal streak began (kept while the streak continues).
func (t *Telemetry) RecordRefusal(step, code string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.readStatus("refused_since") == nil {
		t.setStatus("refused_since", fmt.Sprintf("%d", int64(t.clock())))
	}
	t.setStatus("refusal_step", step)
	t.setStatus("refusal_code", code)
}

// ClearRefusal ends the refusal streak.
func (t *Telemetry) ClearRefusal() {
	t.mu.Lock()
	defer t.mu.Unlock()
	_, _ = t.db.Exec(`DELETE FROM status WHERE key IN ('refused_since','refusal_step','refusal_code')`)
}

// RecordStep ports record_step: last_ms, count and total_ms.
func (t *Telemetry) RecordStep(step string, seconds float64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	ms := seconds * 1000.0
	_, _ = t.db.Exec(`INSERT INTO steps(step, last_ms, count, total_ms)
		VALUES(?, ?, 1, ?)
		ON CONFLICT(step) DO UPDATE SET last_ms = excluded.last_ms,
		count = count + 1, total_ms = total_ms + excluded.total_ms`,
		step, ms, ms)
}

// TelemetrySummary is the summary() shape.
type TelemetrySummary struct {
	HeartbeatAccepted int
	HeartbeatFailed   int
	HeartbeatState    *string
	ReporterState     *string
	LastErrorCategory *string
	// LastOkAt is the unix time of the last successful reporter step.
	LastOkAt *int64
	StepsMs  map[string]float64
	// Refusal is set while the center refuses a network step.
	Refusal *RefusalSummary
}

// RefusalSummary is the current center refusal of a network step.
type RefusalSummary struct {
	Step  string
	Code  string
	Since int64
}

// Summary ports summary().
func (t *Telemetry) Summary() TelemetrySummary {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := TelemetrySummary{StepsMs: map[string]float64{}}
	var value int64
	_ = t.db.QueryRow(`SELECT value FROM counters WHERE key = 'heartbeat_accepted'`).Scan(&value)
	out.HeartbeatAccepted = int(value)
	value = 0
	_ = t.db.QueryRow(`SELECT value FROM counters WHERE key = 'heartbeat_failed'`).Scan(&value)
	out.HeartbeatFailed = int(value)
	out.HeartbeatState = t.readStatus("heartbeat_state")
	out.ReporterState = t.readStatus("reporter_state")
	out.LastErrorCategory = t.readStatus("last_error_category")
	out.LastOkAt = readLastOk(t.db)
	out.Refusal = t.refusal()
	rows, err := t.db.Query(`SELECT step, last_ms FROM steps`)
	if err == nil {
		defer rows.Close()
		for rows.Next() {
			var step string
			var ms float64
			if err := rows.Scan(&step, &ms); err == nil {
				out.StepsMs[step] = ms
			}
		}
	}
	return out
}

func (t *Telemetry) refusal() *RefusalSummary {
	return readRefusal(t.db)
}

func readRefusal(db *sql.DB) *RefusalSummary {
	get := func(key string) (string, bool) {
		var v string
		err := db.QueryRow(`SELECT value FROM status WHERE key = ?`, key).Scan(&v)
		return v, err == nil
	}
	step, ok1 := get("refusal_step")
	code, ok2 := get("refusal_code")
	if !ok1 || !ok2 {
		return nil
	}
	out := &RefusalSummary{Step: step, Code: code}
	if since, ok := get("refused_since"); ok {
		fmt.Sscanf(since, "%d", &out.Since)
	}
	return out
}

// NetworkStatus is the reporter part of `status`: read-only from
// agent-telemetry.sqlite; nil when the file or a reporter state is
// absent.
type NetworkStatus struct {
	ReporterState     string
	LastErrorCategory *string
	LastOkAt          *int64
	Refusal           *RefusalSummary
}

// ReadNetworkStatus opens path read-only (never creating it).
func ReadNetworkStatus(path string) *NetworkStatus {
	if _, err := os.Stat(path); err != nil {
		return nil
	}
	db, err := sql.Open("sqlite", "file:"+path+"?mode=ro")
	if err != nil {
		return nil
	}
	defer db.Close()
	var state string
	if err := db.QueryRow(`SELECT value FROM status WHERE key = 'reporter_state'`).Scan(&state); err != nil {
		return nil
	}
	out := &NetworkStatus{ReporterState: state, Refusal: readRefusal(db), LastOkAt: readLastOk(db)}
	var cat string
	if err := db.QueryRow(`SELECT value FROM status WHERE key = 'last_error_category'`).Scan(&cat); err == nil {
		out.LastErrorCategory = &cat
	}
	return out
}

func readLastOk(db *sql.DB) *int64 {
	var v string
	var n int64
	if db.QueryRow(`SELECT value FROM status WHERE key = 'last_ok_at'`).Scan(&v) != nil {
		return nil
	}
	if _, err := fmt.Sscanf(v, "%d", &n); err != nil {
		return nil
	}
	return &n
}

func (t *Telemetry) readStatus(key string) *string {
	var value string
	if err := t.db.QueryRow(`SELECT value FROM status WHERE key = ?`, key).Scan(&value); err != nil {
		return nil
	}
	return &value
}

// Close releases the telemetry database handle.
func (t *Telemetry) Close() error {
	return t.db.Close()
}
