// journal.go is a behavior-equivalent Go port of
// platform/app/openwises_licensing/journal.py (128 lines).
//
// Explicit SQLite journal for customer-side candidate/isolated tests.
// No runtime imports or production initializer. Platform PG authority is
// separate. The supplied Lease must be freshly verified by a real transport
// adapter.
//
// Port notes: Python opens a short-lived sqlite3 connection per operation
// with busy_timeout=5000 and a transaction context manager (commit on
// success, rollback on error). The Go port keeps one *sql.DB capped at a
// single connection and drives BEGIN/BEGIN IMMEDIATE/COMMIT/ROLLBACK
// explicitly on one *sql.Conn, which preserves the same serialization and
// commit/rollback outcomes. Stored payloads keep the Python key order
// (sorted) and separators, so journal files are interchangeable with the
// Python implementation.
package licensing

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"syscall"

	_ "modernc.org/sqlite"
)

var errInvalidStoredState = errors.New("Invalid stored heartbeat state")

type rowQuerier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

type txOps interface {
	rowQuerier
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

// StateJournal persists heartbeat states in a private SQLite file
// (Python journal.StateJournal).
type StateJournal struct {
	db   *sql.DB
	path string
}

// NewStateJournal ports StateJournal.__init__: the journal directory must be
// private (not a symlink, no group/other permission bits), the journal file
// must not be a symlink, is created 0600 if missing, and must be a private
// regular file. An existing database whose licensing_state columns differ
// from the expected schema is rejected instead of migrated implicitly.
func NewStateJournal(path string) (*StateJournal, error) {
	parent := filepath.Dir(path)
	info, err := os.Lstat(parent)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%w: Private journal directory required", ErrPermission)
	}
	if fi, err := os.Lstat(path); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%w: Journal symlink forbidden", ErrPermission)
	}
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	st, statErr := f.Stat()
	_ = f.Close()
	if statErr != nil {
		return nil, statErr
	}
	if !st.Mode().IsRegular() || st.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%w: Private regular journal required", ErrPermission)
	}
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=busy_timeout(5000)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	j := &StateJournal{db: db, path: path}
	if _, err := db.Exec("CREATE TABLE IF NOT EXISTS licensing_state(license_id TEXT,instance_id TEXT,payload TEXT NOT NULL,receipt TEXT,PRIMARY KEY(license_id,instance_id))"); err != nil {
		_ = db.Close()
		return nil, err
	}
	cols, err := tableColumns(db, "licensing_state")
	if err != nil {
		_ = db.Close()
		return nil, err
	}
	if !equalStrings(cols, []string{"license_id", "instance_id", "payload", "receipt"}) {
		_ = db.Close()
		return nil, errors.New("Journal requires explicit schema migration")
	}
	return j, nil
}

// Close releases the underlying database handle.
func (j *StateJournal) Close() error { return j.db.Close() }

func tableColumns(db *sql.DB, table string) ([]string, error) {
	rows, err := db.Query("PRAGMA table_info(" + table + ")")
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var cols []string
	for rows.Next() {
		var cid int
		var name, typ string
		var notNull int
		var dflt sql.NullString
		var pk int
		if err := rows.Scan(&cid, &name, &typ, &notNull, &dflt, &pk); err != nil {
			return nil, err
		}
		cols = append(cols, name)
	}
	return cols, rows.Err()
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// withTx mirrors the Python `with connection:` block on a dedicated
// connection: COMMIT when fn returns nil, ROLLBACK otherwise.
func (j *StateJournal) withTx(immediate bool, fn func(txOps) error) error {
	ctx := context.Background()
	conn, err := j.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	begin := "BEGIN"
	if immediate {
		begin = "BEGIN IMMEDIATE"
	}
	if _, err := conn.ExecContext(ctx, begin); err != nil {
		return err
	}
	if err := fn(conn); err != nil {
		_, _ = conn.ExecContext(ctx, "ROLLBACK")
		return err
	}
	if _, err := conn.ExecContext(ctx, "COMMIT"); err != nil {
		return err
	}
	return nil
}

// decodeState strictly decodes a stored payload the way Python's
// HeartbeatState(**json.loads(...)) plus valid_state would: unknown keys,
// missing required keys, nulls and non-integer numbers are all invalid.
// sequence and receipt_id fall back to their dataclass defaults when absent.
func decodeState(payload []byte) (*HeartbeatState, error) {
	var raw map[string]json.RawMessage
	dec := json.NewDecoder(bytes.NewReader(payload))
	if err := dec.Decode(&raw); err != nil {
		return nil, errInvalidStoredState
	}
	known := map[string]bool{
		"license_id": true, "instance_id": true, "revision": true,
		"last_success_at": true, "max_seen_at": true, "challenge_id": true,
		"sequence": true, "receipt_id": true,
	}
	for k := range raw {
		if !known[k] {
			return nil, errInvalidStoredState
		}
	}
	getInt := func(key string, def *int64) (int64, error) {
		rawV, ok := raw[key]
		if !ok {
			if def != nil {
				return *def, nil
			}
			return 0, errInvalidStoredState
		}
		s := string(rawV)
		if !integerSyntax.MatchString(s) {
			return 0, errInvalidStoredState
		}
		n, err := strconv.ParseInt(s, 10, 64)
		if err != nil {
			return 0, errInvalidStoredState
		}
		return n, nil
	}
	getStr := func(key string, def *string) (string, error) {
		rawV, ok := raw[key]
		if !ok {
			if def != nil {
				return *def, nil
			}
			return "", errInvalidStoredState
		}
		var s string
		if err := json.Unmarshal(rawV, &s); err != nil {
			return "", errInvalidStoredState
		}
		return s, nil
	}
	zero := int64(0)
	empty := ""
	var st HeartbeatState
	var err error
	if st.LicenseID, err = getStr("license_id", nil); err != nil {
		return nil, err
	}
	if st.InstanceID, err = getStr("instance_id", nil); err != nil {
		return nil, err
	}
	if st.Revision, err = getInt("revision", nil); err != nil {
		return nil, err
	}
	if st.LastSuccessAt, err = getInt("last_success_at", nil); err != nil {
		return nil, err
	}
	if st.MaxSeenAt, err = getInt("max_seen_at", nil); err != nil {
		return nil, err
	}
	if st.ChallengeID, err = getStr("challenge_id", nil); err != nil {
		return nil, err
	}
	if st.Sequence, err = getInt("sequence", &zero); err != nil {
		return nil, err
	}
	if st.ReceiptID, err = getStr("receipt_id", &empty); err != nil {
		return nil, err
	}
	return &st, nil
}

// marshalState renders a state exactly like Python's
// json.dumps(asdict(state), sort_keys=True): sorted keys, ", " between
// items, ": " after each key.
func marshalState(st *HeartbeatState) string {
	return fmt.Sprintf(
		`{"challenge_id": %s, "instance_id": %s, "last_success_at": %d, "license_id": %s, "max_seen_at": %d, "receipt_id": %s, "revision": %d, "sequence": %d}`,
		jsonString(st.ChallengeID), jsonString(st.InstanceID), st.LastSuccessAt,
		jsonString(st.LicenseID), st.MaxSeenAt, jsonString(st.ReceiptID),
		st.Revision, st.Sequence)
}

func jsonString(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func (j *StateJournal) readState(q rowQuerier, binding *Binding) (*HeartbeatState, error) {
	var payload string
	err := q.QueryRowContext(context.Background(),
		"SELECT payload FROM licensing_state WHERE license_id=? AND instance_id=?",
		binding.LicenseID, binding.InstanceID).Scan(&payload)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	state, err := decodeState([]byte(payload))
	if err != nil {
		return nil, err
	}
	if !ValidState(state, binding) {
		return nil, errInvalidStoredState
	}
	return state, nil
}

func (j *StateJournal) writeState(q txOps, binding *Binding, state *HeartbeatState, receipt *string) error {
	if !ValidState(state, binding) {
		return errors.New("Invalid heartbeat state")
	}
	payload := marshalState(state)
	ctx := context.Background()
	if receipt == nil {
		_, err := q.ExecContext(ctx,
			"UPDATE licensing_state SET payload=? WHERE license_id=? AND instance_id=?",
			payload, binding.LicenseID, binding.InstanceID)
		return err
	}
	_, err := q.ExecContext(ctx,
		"INSERT INTO licensing_state(license_id,instance_id,payload,receipt) VALUES(?,?,?,?) ON CONFLICT(license_id,instance_id) DO UPDATE SET payload=excluded.payload,receipt=excluded.receipt",
		binding.LicenseID, binding.InstanceID, payload, *receipt)
	return err
}

// Load returns the stored state for a binding, or (nil, nil) when absent
// (Python StateJournal.load).
func (j *StateJournal) Load(binding *Binding) (*HeartbeatState, error) {
	return j.readState(j.db, binding)
}

// RecordVerified ports StateJournal.record_verified: verify the receipt,
// then atomically accept the heartbeat against the stored watermark and
// persist the new state together with the receipt token.
func (j *StateJournal) RecordVerified(token string, trust *ReceiptTrust, binding *Binding, now int64, expectedChallenge string) (*Lease, error) {
	lease, err := VerifyReceipt(token, trust, binding, expectedChallenge, now)
	if err != nil {
		return nil, err
	}
	err = j.withTx(true, func(tx txOps) error {
		previous, err := j.readState(tx, binding)
		if err != nil {
			return err
		}
		state, err := AcceptHeartbeat(binding, lease, now, expectedChallenge, previous)
		if err != nil {
			return err
		}
		return j.writeState(tx, binding, state, &token)
	})
	if err != nil {
		return nil, err
	}
	return lease, nil
}

func (j *StateJournal) verified(q rowQuerier, trust *ReceiptTrust, binding *Binding, now int64, state *HeartbeatState) (*Lease, error) {
	var receipt sql.NullString
	err := q.QueryRowContext(context.Background(),
		"SELECT receipt FROM licensing_state WHERE license_id=? AND instance_id=?",
		binding.LicenseID, binding.InstanceID).Scan(&receipt)
	if state == nil || err != nil || !receipt.Valid || receipt.String == "" || now < state.MaxSeenAt {
		return nil, ErrReceipt
	}
	lease, err := VerifyReceipt(receipt.String, trust, binding, state.ChallengeID, now)
	if err != nil {
		return nil, err
	}
	if lease.Sequence != state.Sequence || lease.ReceiptID != state.ReceiptID ||
		lease.IssuedAt != state.LastSuccessAt || lease.Revision != state.Revision {
		return nil, ErrReceipt
	}
	return lease, nil
}

// LoadVerified ports StateJournal.load_verified: re-verify the stored
// receipt against the stored state and return the lease.
func (j *StateJournal) LoadVerified(trust *ReceiptTrust, binding *Binding, now int64) (*Lease, error) {
	var lease *Lease
	err := j.withTx(false, func(tx txOps) error {
		state, err := j.readState(tx, binding)
		if err != nil {
			return err
		}
		lease, err = j.verified(tx, trust, binding, now, state)
		return err
	})
	if err != nil {
		return nil, err
	}
	return lease, nil
}

// CheckPreverified ports StateJournal._check_preverified: decide with a
// lease the caller already verified, persisting the wall-time high-water
// mark on every valid monotonic request (including denied/expired ones, so
// restarts cannot silently erase a seen cutoff). Errors propagate, as in
// Python.
func (j *StateJournal) CheckPreverified(action string, binding *Binding, lease *Lease, now, revision, entitlementEnd int64, status string) (Decision, error) {
	if RecoveryActions[action] {
		return Decide(action, binding, lease, now, revision, entitlementEnd, status, nil), nil
	}
	var result Decision
	err := j.withTx(true, func(tx txOps) error {
		state, err := j.readState(tx, binding)
		if err != nil {
			return err
		}
		result = Decide(action, binding, lease, now, revision, entitlementEnd, status, state)
		if state != nil && now >= state.MaxSeenAt {
			next, err := ObserveTime(state, binding, now)
			if err != nil {
				return err
			}
			if err := j.writeState(tx, binding, next, nil); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return Decision{}, err
	}
	return result, nil
}

// CheckVerified ports StateJournal.check_verified: decide using the stored
// receipt re-verified against the stored state. Any verification or storage
// failure becomes deny("unverified_receipt"); the seen cutoff is still
// persisted when possible so rolling the clock back cannot resurrect the
// cached grant.
func (j *StateJournal) CheckVerified(action string, trust *ReceiptTrust, binding *Binding, now, revision, entitlementEnd int64, status string) Decision {
	if RecoveryActions[action] {
		return Decide(action, binding, nil, now, revision, entitlementEnd, status, nil)
	}
	result, err := j.checkVerifiedInner(action, trust, binding, now, revision, entitlementEnd, status)
	if err != nil {
		return Deny("unverified_receipt")
	}
	return result
}

func (j *StateJournal) checkVerifiedInner(action string, trust *ReceiptTrust, binding *Binding, now, revision, entitlementEnd int64, status string) (Decision, error) {
	var result Decision
	err := j.withTx(true, func(tx txOps) error {
		state, err := j.readState(tx, binding)
		if err != nil {
			return err
		}
		lease, verr := j.verified(tx, trust, binding, now, state)
		switch {
		case verr == nil:
			result = Decide(action, binding, lease, now, revision, entitlementEnd, status, state)
		case errors.Is(verr, ErrReceipt):
			result = Deny("unverified_receipt")
		default:
			return verr
		}
		if state != nil && now >= state.MaxSeenAt {
			next, err := ObserveTime(state, binding, now)
			if err != nil {
				return err
			}
			if err := j.writeState(tx, binding, next, nil); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return Decision{}, err
	}
	return result, nil
}
