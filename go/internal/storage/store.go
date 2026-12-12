package storage

import "errors"

// Dialect names the two physical SQL dialects the shared repository
// contracts target. All dialect differences (integer width, type-check
// formulation, placeholder style) are confined to this package; business
// code above the repository layer never sees dialect SQL (migration plan
// section 2.1, issue #35 storage-adapter rule).
type Dialect string

const (
	DialectSQLite   Dialect = "sqlite"
	DialectPostgres Dialect = "postgres"
)

// Logical column types of the shared schema model. The physical mapping
// is pinned by the ACKed admission DDL V2 and the migration plan:
//
//	text -> TEXT in both dialects
//	int  -> SQLite INTEGER, PostgreSQL BIGINT (signed int64; a 32-bit
//	        PostgreSQL INTEGER is NOT equivalent)
//
// Identifiers are TEXT, timestamps are INTEGER Unix epoch seconds UTC
// (see checkEpochSeconds), booleans are INTEGER 0/1, and optimistic
// concurrency is an INTEGER version column updated by CAS.
const (
	TypeText = "text"
	TypeInt  = "int"
)

// Sentinel errors of the storage contracts. Callers test with errors.Is.
var (
	// ErrNotFound: no row exists for the given key.
	ErrNotFound = errors.New("storage: not found")
	// ErrVersionConflict: a CAS update matched no row because the stored
	// version differs from the expected one (or the row vanished).
	ErrVersionConflict = errors.New("storage: version conflict")
	// ErrDigestConflict: an idempotent create was replayed with the same
	// order id but a different original digest. The original record is
	// preserved; a conflict event is committed through the CAS protocol.
	ErrDigestConflict = errors.New("storage: order digest conflict")
	// ErrSlotOccupied: the partial unique active-slot index rejected a
	// second concurrently active admission for the same slot key.
	ErrSlotOccupied = errors.New("storage: active slot occupied")
	// ErrPinnedInstance: a local-role operation named an instance other
	// than the repository's constructor-pinned instance (DDL V2, B2).
	ErrPinnedInstance = errors.New("storage: instance not pinned to this repository")
	// ErrMappingUnverified: the local<->native user mapping required by
	// B2 is absent, ambiguous, or disagrees with the record; admission
	// is denied while mapping enforcement is unverified.
	ErrMappingUnverified = errors.New("storage: local/native user mapping unverified")
	// ErrTimestampUnit: a timestamp is outside the epoch-seconds range,
	// which is how millisecond-scale values are rejected (DDL V2, B1:
	// the SQL integer range alone cannot identify a millisecond input,
	// so the repository range-checks every timestamp it writes).
	ErrTimestampUnit = errors.New("storage: timestamp is not epoch seconds")
	// ErrCanonicalMismatch: canonical bytes stored in the admission
	// contract (observation, closure evidence, event facts) do not hash
	// to the digest recorded beside them. Digests are verified as
	// sha256 of the exact bytes on write and on read (DDL V2).
	ErrCanonicalMismatch = errors.New("storage: canonical bytes do not match their digest")
	// ErrHistoryBroken: the stored event chain does not reconstruct the
	// record (count, contiguous version steps, target binding, or the
	// first event's observation purpose), so the read side refuses to
	// present the record as authoritative.
	ErrHistoryBroken = errors.New("storage: event history does not reconstruct the record")
	// ErrEvidenceUnverified: a terminal transition or a provider
	// session binding was attempted without a trusted evidence adapter
	// proof bound to the record; with no adapter configured the
	// operation is denied outright (fail-closed, DDL V2).
	ErrEvidenceUnverified = errors.New("storage: terminal evidence unverified")
	// ErrTerminalClosed: the record is in a terminal state, and
	// terminal states have no outgoing transitions.
	ErrTerminalClosed = errors.New("storage: terminal state is closed")
	// ErrTransitionDenied: the transition violates the state contract,
	// for example by resetting the one-way provider_seen latch.
	ErrTransitionDenied = errors.New("storage: transition denied by the state contract")
	// ErrImmutableField: a transition callback attempted to rewrite a
	// field frozen at creation (identity, binding, canonical facts).
	ErrImmutableField = errors.New("storage: immutable field mutation attempted")
)

// maxEpochSeconds is the largest accepted timestamp: 9999999999 is the
// year 2286 in epoch seconds, while current millisecond timestamps are
// ~1.8e12, so anything above this bound is not an epoch-seconds value.
const maxEpochSeconds = 9999999999

// checkEpochSeconds enforces the B1 clock contract on a value about to
// be persisted: integer Unix epoch seconds UTC, never milliseconds.
func checkEpochSeconds(v int64) error {
	if v < 0 || v > maxEpochSeconds {
		return ErrTimestampUnit
	}
	return nil
}
