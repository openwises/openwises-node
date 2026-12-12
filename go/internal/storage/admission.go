package storage

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"database/sql/driver"
	"encoding/hex"
	"fmt"
	"strings"
	"sync"

	_ "modernc.org/sqlite"
)

// Admission states, pinned by the ACKed DDL V2 state CHECK and the
// schema review: the active set occupies the partial unique slot index;
// the terminal set is closed (a terminal transition must carry the
// closure evidence raw/digest pair).
var (
	ActiveStates   = []string{"reserved", "creating", "issued", "uncertain", "paid_review", "applying", "held_review"}
	TerminalStates = []string{"fulfilled", "released", "cancelled_expired"}
)

// Event kinds, pinned by the ACKed DDL V2 kind CHECK.
var EventKinds = []string{"observation", "transition", "order_digest_conflict", "closure"}

func isStateIn(set []string, s string) bool {
	for _, v := range set {
		if v == s {
			return true
		}
	}
	return false
}

// IsActiveState reports whether s occupies an active slot.
func IsActiveState(s string) bool { return isStateIn(ActiveStates, s) }

// IsTerminalState reports whether s is a terminal (closed) state.
func IsTerminalState(s string) bool { return isStateIn(TerminalStates, s) }

func validEventKind(k string) bool { return isStateIn(EventKinds, k) }

// AdmissionRecord is the union of the center (operator_admissions) and
// instance (operator_local_admissions) rows. Fields a role does not
// have stay zero and are never written for that role; the role column
// lists below are the single source for INSERT/SELECT construction and
// are asserted against the ACKed DDL text by the schema tests.
//
// Timestamps (Created, Updated) are integer Unix epoch seconds UTC
// (B1). Version starts at 1 on creation and increases by exactly one
// per committed event (the event chain is the version history).
type AdmissionRecord struct {
	ReservationID         string
	OrderID               string
	OperatorID            string
	InstanceID            string
	LocalUserID           string
	NativeUserID          string // instance role only
	BindingID             string
	RawContractHash       string
	ObservationRaw        string
	ObservationDigest     string
	LocalPlanRef          string // center role only
	PolicyFingerprint     string // center role only
	PolicyGeneration      string // instance role only
	GatewayWriterOwner    string // instance role only
	State                 string
	MerchantProfile       string // center role only
	Environment           string // center role only
	ContextHash           string // center role only
	ProviderSessionRef    *string
	ClosureEvidenceRaw    *string
	ClosureEvidenceDigest *string
	BindingRevision       int64
	Version               int64
	ProviderSeen          int64 // 0 or 1
	Created               int64 // epoch seconds
	Updated               int64 // epoch seconds
}

// AdmissionEvent is one immutable entry of operator_admission_events.
// Events are append-only: the repository exposes Append/List and no
// update or delete path.
type AdmissionEvent struct {
	EventID       string
	ReservationID string
	OrderID       string
	Kind          string
	FactsRaw      string
	FactsDigest   string
	ActorRef      string
	DeviceRef     *string
	PriorVersion  int64
	NewVersion    int64
	Created       int64 // epoch seconds
}

// LocalUserResolver is the canonical trusted resolver of DDL V2
// obligation B2: it must establish a one-to-one bijection between a
// local user id and a native user id inside the pinned instance, and
// deny aliases, ambiguity and missing mappings (return an error). The
// repository denies admission while no verified resolver is configured.
//
// A forward lookup alone cannot prove a bijection, so the repository
// additionally requires the BidirectionalLocalUserResolver extension:
// the reverse edge of a stored pair is re-checked on every operation,
// which is what makes a revoked or re-pointed mapping deny reads and
// writes instead of silently authorizing stale mutations.
type LocalUserResolver interface {
	ResolveNativeUser(localUserID string) (string, error)
}

// BidirectionalLocalUserResolver is a LocalUserResolver that can also
// resolve the reverse edge, native -> local. The repository requires
// this extension for the instance role: ResolveLocalUser(native) must
// return exactly the local id that resolved to native, and must error
// on a missing or ambiguous (aliased) reverse edge.
type BidirectionalLocalUserResolver interface {
	LocalUserResolver
	ResolveLocalUser(nativeUserID string) (string, error)
}

// ClosureEvidence is the verified terminal proof a
// TerminalEvidenceVerifier returns for one closure: the exact evidence
// type, the provider reference the evidence binds to, and the epoch
// second at which the trusted adapter verified it.
type ClosureEvidence struct {
	Type        string
	ProviderRef string
	FreshAt     int64 // epoch seconds
}

// TerminalEvidenceVerifier is the trusted evidence seam of DDL V2 for
// terminal transitions and provider-session bindings. Verifying exact
// evidence type, target binding, provenance and freshness is the
// adapter's job; the repository only accepts a transition when the
// adapter's proof binds to the provider session recorded on the row
// itself and is fresh within the record's lifetime. The repository
// ships no implementation: with no verifier configured, terminal
// transitions and session bindings are denied (fail-closed), so this
// generic store can never be consumed as a validated admission
// authority by accident.
type TerminalEvidenceVerifier interface {
	// VerifyClosure verifies the closure evidence raw bytes for a
	// transition of rec into targetState and returns the proof it
	// established.
	VerifyClosure(ctx context.Context, rec *AdmissionRecord, targetState string, raw []byte) (*ClosureEvidence, error)
	// VerifySessionRef attests that sessionRef is a genuine provider
	// session bound to rec (its order, operator and instance).
	VerifySessionRef(ctx context.Context, rec *AdmissionRecord, sessionRef string) error
}

// AdmissionRepository is the shared admission storage contract for both
// roles and both dialects (the PostgreSQL center implementation lands
// with the center slice; this slice ships the isolated SQLite one).
//
// Protocol (from the ACKed DDL V2 repository obligations):
//   - Create is idempotent per order: same order + same original digest
//     returns the original record; same order + different digest is
//     rejected with ErrDigestConflict, preserves the original, and
//     commits a conflict event through the CAS protocol below.
//   - Every mutation is a CAS on (reservation_id, version) affecting
//     exactly one row, and appends its event in the SAME transaction;
//     the appended event's prior/new versions are the CAS versions, so
//     the first event of a record is always prior 0 -> new 1 and the
//     chain has no gaps.
//   - Events are exposed only through AppendEvent/ListEvents.
//   - The instance role is pinned to one instance per database, and
//     every operation re-verifies the stored row's pin plus the CURRENT
//     bidirectional local<->native mapping (B2): a revoked or
//     re-pointed mapping denies reads and writes alike, and an order
//     replay never returns or mutates another instance's row.
//   - Canonical facts are verified, never trusted: every digest stored
//     beside raw bytes must equal the sha256 of those exact bytes, the
//     first event of a record must be its observation, and reads
//     reconstruct the full event chain before presenting a record.
//   - Terminal transitions, provider-session bindings and the slot
//     release they imply require a trusted TerminalEvidenceVerifier;
//     with none configured they are denied (fail-closed). Terminal
//     states have no outgoing transitions and provider_seen never
//     resets. Transition callbacks may only touch the mutable field
//     set; the repository returns the committed row, not the
//     callback's working copy.
type AdmissionRepository interface {
	Create(ctx context.Context, rec *AdmissionRecord, firstEvent AdmissionEvent) (*AdmissionRecord, error)
	Get(ctx context.Context, reservationID string) (*AdmissionRecord, error)
	Transition(ctx context.Context, reservationID string, expectVersion int64, ev AdmissionEvent, mutate func(*AdmissionRecord) error) (*AdmissionRecord, error)
	AppendEvent(ctx context.Context, ev AdmissionEvent) (*AdmissionEvent, error)
	ListEvents(ctx context.Context, reservationID string) ([]AdmissionEvent, error)
}

type admissionRole struct {
	table   string
	columns []string
	local   bool
}

var centerAdmissionRole = admissionRole{
	table: "operator_admissions",
	columns: []string{
		"reservation_id", "order_id", "operator_id", "instance_id", "local_user_id",
		"binding_id", "raw_contract_hash", "observation_raw", "observation_digest",
		"local_plan_ref", "policy_fingerprint", "state", "merchant_profile",
		"environment", "context_hash", "provider_session_ref",
		"closure_evidence_raw", "closure_evidence_digest", "binding_revision",
		"version", "provider_seen", "created", "updated",
	},
}

var localAdmissionRole = admissionRole{
	table: "operator_local_admissions",
	columns: []string{
		"reservation_id", "native_user_id", "order_id", "operator_id", "instance_id",
		"local_user_id", "binding_id", "raw_contract_hash", "observation_raw",
		"observation_digest", "policy_generation", "gateway_writer_owner", "state",
		"closure_evidence_raw", "closure_evidence_digest", "binding_revision",
		"version", "provider_seen", "created", "updated",
	},
	local: true,
}

var admissionEventColumns = []string{
	"event_id", "reservation_id", "order_id", "kind", "facts_raw", "facts_digest",
	"actor_ref", "device_ref", "prior_version", "new_version", "created",
}

var (
	insertEventSQL = fmt.Sprintf("INSERT INTO operator_admission_events (%s) VALUES (%s)",
		strings.Join(admissionEventColumns, ", "), placeholders(len(admissionEventColumns)))
	loadEventsSQL = fmt.Sprintf("SELECT %s FROM operator_admission_events WHERE reservation_id = ? ORDER BY new_version ASC",
		strings.Join(admissionEventColumns, ", "))
)

// OpenAdmissionSQLite opens a user-side SQLite database in the stock
// format (the file is created by SQLite itself and stays readable by
// the Python implementation), with foreign-key enforcement on, as the
// ACKed DDL requires at repository initialization.
func OpenAdmissionSQLite(path string) (*sql.DB, error) {
	db, err := sql.Open(admissionDriver, admissionDSN(path))
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	return db, nil
}

// InitAdmissionSchema creates the admission tables from DDL text (the
// ACKed SQLite block for the role, in tests read from the fixtures).
func InitAdmissionSchema(ctx context.Context, db *sql.DB, ddlText string) error {
	if _, err := db.ExecContext(ctx, "PRAGMA foreign_keys=ON"); err != nil {
		return err
	}
	for _, stmt := range splitStatements(ddlText) {
		if strings.TrimSpace(stmt) == "" {
			continue
		}
		if _, err := db.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("storage: admission schema init: %w", err)
		}
	}
	return nil
}

// SQLiteAdmissionRepo is the isolated-fixture AdmissionRepository over
// SQLite. For the instance role it is constructor-pinned to one
// instance id and requires a verified LocalUserResolver (B2).
type SQLiteAdmissionRepo struct {
	db       *sql.DB
	role     admissionRole
	pinned   string // instance role only
	resolver LocalUserResolver
	verifier TerminalEvidenceVerifier
	stmts    stmtCache // prepared statements per driver connection
	texts    sync.Map  // memoized generated SQL text
}

// NewCenterAdmissionRepo builds the center-role repository.
func NewCenterAdmissionRepo(db *sql.DB) *SQLiteAdmissionRepo {
	return &SQLiteAdmissionRepo{db: db, role: centerAdmissionRole}
}

// NewLocalAdmissionRepo builds the instance-role repository pinned to
// pinnedInstance. resolver may be nil, in which case Create is denied
// with ErrMappingUnverified (mapping enforcement not yet implemented
// means reservations stay disabled, per B2).
func NewLocalAdmissionRepo(db *sql.DB, pinnedInstance string, resolver LocalUserResolver) *SQLiteAdmissionRepo {
	return &SQLiteAdmissionRepo{db: db, role: localAdmissionRole, pinned: pinnedInstance, resolver: resolver}
}

var _ AdmissionRepository = (*SQLiteAdmissionRepo)(nil)

// WithTerminalEvidenceVerifier configures the trusted evidence adapter
// required for terminal transitions and provider-session bindings, and
// returns the repository. Without it those operations are denied with
// ErrEvidenceUnverified (fail-closed).
func (r *SQLiteAdmissionRepo) WithTerminalEvidenceVerifier(v TerminalEvidenceVerifier) *SQLiteAdmissionRepo {
	r.verifier = v
	return r
}

// inTx runs fn inside one BEGIN IMMEDIATE transaction on a dedicated
// connection (the licensing journal pattern: max 1 open conn plus
// explicit transaction control preserves Python's serialization).
//
// Cleanup is deferred and panic-safe: a panicking callback is
// converted into an error and the transaction is rolled back before
// the connection returns to the pool, so the next user of the pooled
// connection never inherits a dangling BEGIN.
func (r *SQLiteAdmissionRepo) inTx(ctx context.Context, fn func(ctx context.Context, conn queryer) error) (err error) {
	conn, err := r.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	// The whole transaction runs on the dedicated driver connection with
	// cached prepared statements (admission_stmtcache.go).
	return conn.Raw(func(raw any) (err error) {
		dc, ok := raw.(driver.Conn)
		if !ok {
			return fmt.Errorf("storage: unexpected driver connection %T", raw)
		}
		q := &driverQueryer{dc: dc, stmts: r.stmts.forConn(dc), cache: &r.stmts}
		if _, err := q.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
			return err
		}
		committed := false
		defer func() {
			if !committed {
				_, _ = q.ExecContext(context.Background(), "ROLLBACK")
			}
		}()
		defer func() {
			if p := recover(); p != nil {
				err = fmt.Errorf("storage: transaction callback panicked: %v", p)
			}
		}()
		if err := fn(ctx, q); err != nil {
			return err
		}
		if _, err := q.ExecContext(ctx, "COMMIT"); err != nil {
			return err
		}
		committed = true
		return nil
	})
}

func (r *SQLiteAdmissionRepo) checkPinned(rec *AdmissionRecord) error {
	if r.role.local && rec.InstanceID != r.pinned {
		return ErrPinnedInstance
	}
	return nil
}

// prepareLocal runs the B2 gates for the instance role before a create:
// pinned instance, and a verified bijection resolution for the local
// user. It fills rec.NativeUserID from the resolver.
func (r *SQLiteAdmissionRepo) prepareLocal(rec *AdmissionRecord) error {
	if !r.role.local {
		return nil
	}
	if err := r.checkPinned(rec); err != nil {
		return err
	}
	if r.resolver == nil {
		return ErrMappingUnverified
	}
	native, err := r.resolver.ResolveNativeUser(rec.LocalUserID)
	if err != nil || native == "" {
		return ErrMappingUnverified
	}
	if rec.NativeUserID != "" && rec.NativeUserID != native {
		return ErrMappingUnverified
	}
	if err := r.verifyBijection(rec.LocalUserID, native); err != nil {
		return err
	}
	rec.NativeUserID = native
	return nil
}

// verifyBijection proves the reverse edge of one local<->native pair:
// the resolver must be bidirectional and ResolveLocalUser(native) must
// return exactly localUserID. An alias (two local ids resolving to one
// native id) makes the reverse edge ambiguous or different, so the
// first admission under an aliased mapping is denied here, before any
// reservation exists — not merely once a slot happens to be occupied.
func (r *SQLiteAdmissionRepo) verifyBijection(localUserID, nativeUserID string) error {
	bi, ok := r.resolver.(BidirectionalLocalUserResolver)
	if !ok {
		return ErrMappingUnverified
	}
	local, err := bi.ResolveLocalUser(nativeUserID)
	if err != nil || local != localUserID {
		return ErrMappingUnverified
	}
	return nil
}

// verifyStoredMapping re-checks the CURRENT resolver state against a
// stored local record. It runs on every CRUD operation, not just
// Create: if the mapping was revoked or re-pointed after the record
// was created, the operation is denied instead of authorizing a stale
// mutation against a mapping that no longer exists.
func (r *SQLiteAdmissionRepo) verifyStoredMapping(rec *AdmissionRecord) error {
	if !r.role.local {
		return nil
	}
	if r.resolver == nil {
		return ErrMappingUnverified
	}
	native, err := r.resolver.ResolveNativeUser(rec.LocalUserID)
	if err != nil || native == "" || native != rec.NativeUserID {
		return ErrMappingUnverified
	}
	return r.verifyBijection(rec.LocalUserID, rec.NativeUserID)
}

// checkDatabasePin enforces the B2 database scope for the instance
// role: the whole local database belongs to the constructor-pinned
// instance, so the presence of any foreign instance row denies the
// operation before any replay or write.
func (r *SQLiteAdmissionRepo) checkDatabasePin(ctx context.Context, q queryer) error {
	if !r.role.local {
		return nil
	}
	var n int
	row := q.QueryRowContext(ctx,
		r.sqlText("pin", func() string { return fmt.Sprintf("SELECT COUNT(*) FROM %s WHERE instance_id <> ?", r.role.table) }), r.pinned)
	if err := row.Scan(&n); err != nil {
		return err
	}
	if n > 0 {
		return ErrPinnedInstance
	}
	return nil
}
func placeholders(n int) string {
	return strings.TrimSuffix(strings.Repeat("?,", n), ",")
}

// sqlText memoizes the repository's generated SQL (the text depends only
// on the role and the call site, never on values), so each call does not
// re-format it; the statement cache is keyed by this text.
func (r *SQLiteAdmissionRepo) sqlText(key string, build func() string) string {
	if v, ok := r.texts.Load(key); ok {
		return v.(string)
	}
	v := build()
	r.texts.Store(key, v)
	return v
}

func (r *SQLiteAdmissionRepo) insertSQL() string {
	return r.sqlText("insert", func() string { return r.insertSQLText() })
}

func (r *SQLiteAdmissionRepo) insertSQLText() string {
	return fmt.Sprintf("INSERT INTO %s (%s) VALUES (%s)",
		r.role.table, strings.Join(r.role.columns, ", "), placeholders(len(r.role.columns)))
}

func (r *SQLiteAdmissionRepo) selectSQL(where string) string {
	return r.sqlText("select:"+where, func() string {
		return fmt.Sprintf("SELECT %s FROM %s WHERE %s",
			strings.Join(r.role.columns, ", "), r.role.table, where)
	})
}

// recordValue returns the driver value of one column of rec.
func recordValue(rec *AdmissionRecord, col string) any {
	switch col {
	case "reservation_id":
		return rec.ReservationID
	case "order_id":
		return rec.OrderID
	case "operator_id":
		return rec.OperatorID
	case "instance_id":
		return rec.InstanceID
	case "local_user_id":
		return rec.LocalUserID
	case "native_user_id":
		return rec.NativeUserID
	case "binding_id":
		return rec.BindingID
	case "raw_contract_hash":
		return rec.RawContractHash
	case "observation_raw":
		return rec.ObservationRaw
	case "observation_digest":
		return rec.ObservationDigest
	case "local_plan_ref":
		return rec.LocalPlanRef
	case "policy_fingerprint":
		return rec.PolicyFingerprint
	case "policy_generation":
		return rec.PolicyGeneration
	case "gateway_writer_owner":
		return rec.GatewayWriterOwner
	case "state":
		return rec.State
	case "merchant_profile":
		return rec.MerchantProfile
	case "environment":
		return rec.Environment
	case "context_hash":
		return rec.ContextHash
	case "provider_session_ref":
		return strPtrValue(rec.ProviderSessionRef)
	case "closure_evidence_raw":
		return strPtrValue(rec.ClosureEvidenceRaw)
	case "closure_evidence_digest":
		return strPtrValue(rec.ClosureEvidenceDigest)
	case "binding_revision":
		return rec.BindingRevision
	case "version":
		return rec.Version
	case "provider_seen":
		return rec.ProviderSeen
	case "created":
		return rec.Created
	case "updated":
		return rec.Updated
	}
	return nil
}

func strPtrValue(p *string) any {
	if p == nil {
		return nil
	}
	return *p
}

type rowScanner interface {
	Scan(dest ...any) error
}

// scanRecord scans one admission row in the role's column order.
func (r *SQLiteAdmissionRepo) scanRecord(sc rowScanner) (*AdmissionRecord, error) {
	cols := r.role.columns
	strs := map[string]*string{}
	ints := map[string]*int64{}
	nulls := map[string]*sql.NullString{}
	dest := make([]any, len(cols))
	for i, col := range cols {
		switch col {
		case "provider_session_ref", "closure_evidence_raw", "closure_evidence_digest":
			v := &sql.NullString{}
			nulls[col] = v
			dest[i] = v
		case "binding_revision", "version", "provider_seen", "created", "updated":
			v := new(int64)
			ints[col] = v
			dest[i] = v
		default:
			v := new(string)
			strs[col] = v
			dest[i] = v
		}
	}
	if err := sc.Scan(dest...); err != nil {
		return nil, err
	}
	rec := &AdmissionRecord{}
	for col, v := range strs {
		setRecordString(rec, col, *v)
	}
	for col, v := range ints {
		setRecordInt(rec, col, *v)
	}
	for col, v := range nulls {
		if v.Valid {
			s := v.String
			setRecordString(rec, col, s)
			switch col {
			case "provider_session_ref":
				rec.ProviderSessionRef = &s
			case "closure_evidence_raw":
				rec.ClosureEvidenceRaw = &s
			case "closure_evidence_digest":
				rec.ClosureEvidenceDigest = &s
			}
		}
	}
	return rec, nil
}

func setRecordString(rec *AdmissionRecord, col, v string) {
	switch col {
	case "reservation_id":
		rec.ReservationID = v
	case "order_id":
		rec.OrderID = v
	case "operator_id":
		rec.OperatorID = v
	case "instance_id":
		rec.InstanceID = v
	case "local_user_id":
		rec.LocalUserID = v
	case "native_user_id":
		rec.NativeUserID = v
	case "binding_id":
		rec.BindingID = v
	case "raw_contract_hash":
		rec.RawContractHash = v
	case "observation_raw":
		rec.ObservationRaw = v
	case "observation_digest":
		rec.ObservationDigest = v
	case "local_plan_ref":
		rec.LocalPlanRef = v
	case "policy_fingerprint":
		rec.PolicyFingerprint = v
	case "policy_generation":
		rec.PolicyGeneration = v
	case "gateway_writer_owner":
		rec.GatewayWriterOwner = v
	case "state":
		rec.State = v
	case "merchant_profile":
		rec.MerchantProfile = v
	case "environment":
		rec.Environment = v
	case "context_hash":
		rec.ContextHash = v
	}
}

func setRecordInt(rec *AdmissionRecord, col string, v int64) {
	switch col {
	case "binding_revision":
		rec.BindingRevision = v
	case "version":
		rec.Version = v
	case "provider_seen":
		rec.ProviderSeen = v
	case "created":
		rec.Created = v
	case "updated":
		rec.Updated = v
	}
}

func (r *SQLiteAdmissionRepo) loadBy(ctx context.Context, q queryer, where string, arg any) (*AdmissionRecord, error) {
	row := q.QueryRowContext(ctx, r.selectSQL(where), arg)
	rec, err := r.scanRecord(row)
	if err == sql.ErrNoRows {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return rec, nil
}

func (r *SQLiteAdmissionRepo) insertEvent(ctx context.Context, q queryer, ev *AdmissionEvent) error {
	_, err := q.ExecContext(ctx, insertEventSQL,
		ev.EventID, ev.ReservationID, ev.OrderID, ev.Kind, ev.FactsRaw, ev.FactsDigest,
		ev.ActorRef, strPtrValue(ev.DeviceRef), ev.PriorVersion, ev.NewVersion, ev.Created)
	return err
}

// casBump applies the version/updated half of a CAS transition inside
// an open transaction and requires exactly one affected row.
func (r *SQLiteAdmissionRepo) casUpdate(ctx context.Context, q queryer, next *AdmissionRecord, expectVersion int64) error {
	sets := []string{"state = ?", "provider_seen = ?", "closure_evidence_raw = ?",
		"closure_evidence_digest = ?", "binding_revision = ?", "version = ?", "updated = ?"}
	args := []any{next.State, next.ProviderSeen, strPtrValue(next.ClosureEvidenceRaw),
		strPtrValue(next.ClosureEvidenceDigest), next.BindingRevision, next.Version, next.Updated}
	if !r.role.local {
		sets = append([]string{"provider_session_ref = ?"}, sets...)
		args = append([]any{strPtrValue(next.ProviderSessionRef)}, args...)
	}
	res, err := q.ExecContext(ctx,
		r.sqlText("cas", func() string {
			return fmt.Sprintf("UPDATE %s SET %s WHERE reservation_id = ? AND version = ?",
				r.role.table, strings.Join(sets, ", "))
		}),
		append(args, next.ReservationID, expectVersion)...)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrVersionConflict
	}
	return nil
}

// sha256Hex is the canonical digest of the fact contract: lowercase
// hex sha256 of the exact bytes a digest field names.
func sha256Hex(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func strPtrEqual(a, b *string) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

// validateEventFacts checks one event's canonical binding: its digest
// must be the sha256 of its exact facts bytes, and the bytes must be
// well-formed canonical JSON (see parseEventFacts).
func validateEventFacts(ev *AdmissionEvent) error {
	_, err := parseEventFacts(ev)
	return err
}

// validateRecordCanonical checks the record's raw/digest pairs: the
// observation digest must be the sha256 of the observation bytes, and
// a present closure pair must be internally consistent.
func validateRecordCanonical(rec *AdmissionRecord) error {
	if sha256Hex(rec.ObservationRaw) != rec.ObservationDigest {
		return ErrCanonicalMismatch
	}
	if (rec.ClosureEvidenceRaw == nil) != (rec.ClosureEvidenceDigest == nil) {
		return ErrCanonicalMismatch
	}
	if rec.ClosureEvidenceRaw != nil && sha256Hex(*rec.ClosureEvidenceRaw) != *rec.ClosureEvidenceDigest {
		return ErrCanonicalMismatch
	}
	// A digest match is not enough: the observation and closure bytes
	// must be well-formed canonical JSON, and any domain key they
	// carry (kind, order, instance, user, contract hash) must agree
	// with the record they accompany.
	obs, err := parseCanonicalObject(rec.ObservationRaw)
	if err != nil {
		return err
	}
	if err := checkFactsBinding(obs, "observation", rec, 0, 0, false, ErrCanonicalMismatch); err != nil {
		return err
	}
	if rec.ClosureEvidenceRaw != nil {
		cl, err := parseCanonicalObject(*rec.ClosureEvidenceRaw)
		if err != nil {
			return err
		}
		if err := checkFactsBinding(cl, "closure", rec, 0, 0, false, ErrCanonicalMismatch); err != nil {
			return err
		}
	}
	return nil
}

// validateHistory reconstructs a record from its event chain: exactly
// one event per version, contiguous 0->1->... steps bound to this
// record and order, the first event the observation, and every event's
// facts digest matching its bytes. A missing, reordered or tampered
// event makes the history un-reconstructable and the read is refused:
// the repository never presents a record whose past cannot be rebuilt.
func validateHistory(rec *AdmissionRecord, events []AdmissionEvent) error {
	if err := validateRecordCanonical(rec); err != nil {
		return err
	}
	// State and provider_seen are reconstructed from the facts
	// themselves, not merely counted: a direct-SQL rewrite of the
	// record's state that contradicts its own event chain is detected
	// here. Facts that carry no state/provider_seen keys make no claim
	// and are skipped (the repository's minimal golden facts predate
	// the fact schema).
	running := ""
	stateKnown := false
	seenKnown := false
	var seenFinal int64
	if int64(len(events)) != rec.Version {
		return ErrHistoryBroken
	}
	for i := range events {
		ev := &events[i]
		if ev.ReservationID != rec.ReservationID || ev.OrderID != rec.OrderID {
			return ErrHistoryBroken
		}
		if ev.PriorVersion != int64(i) || ev.NewVersion != int64(i)+1 {
			return ErrHistoryBroken
		}
		if i == 0 && ev.Kind != "observation" {
			return ErrHistoryBroken
		}
		facts, err := parseEventFacts(ev)
		if err != nil {
			return err
		}
		conflict := ev.Kind == "order_digest_conflict"
		if conflict {
			// A conflict event is a version-only annotation: its
			// facts describe the rejected create attempt, not the
			// record's progression, so kind/version/state/seen
			// chain checks do not apply to it (identity binding
			// still does).
			if err := checkFactsBinding(facts, "", rec, 0, 0, false, ErrHistoryBroken); err != nil {
				return err
			}
			continue
		}
		if err := checkFactsBinding(facts, ev.Kind, rec, int64(i), int64(i)+1, true, ErrHistoryBroken); err != nil {
			return err
		}
		if i == 0 {
			if s, present := factString(facts, "state"); present {
				if s != "reserved" {
					return ErrHistoryBroken
				}
				running, stateKnown = s, true
			}
		} else {
			if s, present := factString(facts, "from_state"); present {
				if stateKnown && s != running {
					return ErrHistoryBroken
				}
				running, stateKnown = s, true
			}
			if s, present := factString(facts, "to_state"); present {
				running, stateKnown = s, true
			}
		}
		if n, present := factInt(facts, "provider_seen"); present {
			seenFinal, seenKnown = n, true
		}
	}
	if stateKnown && rec.State != running {
		return ErrHistoryBroken
	}
	if seenKnown && rec.ProviderSeen != seenFinal {
		return ErrHistoryBroken
	}
	return nil
}

// checkImmutable rejects a transition callback that rewrote any field
// frozen at creation: identity, binding, canonical facts and the
// creation clock. Only State, ProviderSeen, ProviderSessionRef and the
// closure evidence pair are mutable; Version and Updated are managed
// by the repository itself.
func checkImmutable(cur, next *AdmissionRecord) error {
	if cur.ReservationID != next.ReservationID ||
		cur.OrderID != next.OrderID ||
		cur.OperatorID != next.OperatorID ||
		cur.InstanceID != next.InstanceID ||
		cur.LocalUserID != next.LocalUserID ||
		cur.NativeUserID != next.NativeUserID ||
		cur.BindingID != next.BindingID ||
		cur.RawContractHash != next.RawContractHash ||
		cur.ObservationRaw != next.ObservationRaw ||
		cur.ObservationDigest != next.ObservationDigest ||
		cur.LocalPlanRef != next.LocalPlanRef ||
		cur.PolicyFingerprint != next.PolicyFingerprint ||
		cur.PolicyGeneration != next.PolicyGeneration ||
		cur.GatewayWriterOwner != next.GatewayWriterOwner ||
		cur.MerchantProfile != next.MerchantProfile ||
		cur.Environment != next.Environment ||
		cur.ContextHash != next.ContextHash ||
		cur.BindingRevision != next.BindingRevision ||
		cur.Created != next.Created {
		return ErrImmutableField
	}
	return nil
}

// verifyTerminalEvidence runs the trusted-evidence gate for a terminal
// transition into next.State: a verifier must be configured, its proof
// must bind to the provider session recorded on the row itself (never
// to a reference the closure bytes merely claim), and the proof must
// be fresh within the record's lifetime up to the closing event.
func (r *SQLiteAdmissionRepo) verifyTerminalEvidence(ctx context.Context, cur, next *AdmissionRecord, at int64) error {
	if r.verifier == nil {
		return ErrEvidenceUnverified
	}
	proof, err := r.verifier.VerifyClosure(ctx, cur.deepCopy(), next.State, []byte(*next.ClosureEvidenceRaw))
	if err != nil || proof == nil {
		return ErrEvidenceUnverified
	}
	if proof.Type == "" {
		return ErrEvidenceUnverified
	}
	wantRef := ""
	if cur.ProviderSessionRef != nil {
		wantRef = *cur.ProviderSessionRef
	}
	if proof.ProviderRef != wantRef {
		return ErrEvidenceUnverified
	}
	if err := checkEpochSeconds(proof.FreshAt); err != nil {
		return ErrEvidenceUnverified
	}
	if proof.FreshAt < cur.Created || proof.FreshAt > at {
		return ErrEvidenceUnverified
	}
	return nil
}

// loadEvents reads one record's events in version order from q.
func (r *SQLiteAdmissionRepo) loadEvents(ctx context.Context, q queryer, reservationID string) ([]AdmissionEvent, error) {
	rows, err := q.QueryContext(ctx, loadEventsSQL, reservationID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AdmissionEvent
	for rows.Next() {
		var ev AdmissionEvent
		var device sql.NullString
		if err := rows.Scan(&ev.EventID, &ev.ReservationID, &ev.OrderID, &ev.Kind,
			&ev.FactsRaw, &ev.FactsDigest, &ev.ActorRef, &device,
			&ev.PriorVersion, &ev.NewVersion, &ev.Created); err != nil {
			return nil, err
		}
		if device.Valid {
			s := device.String
			ev.DeviceRef = &s
		}
		out = append(out, ev)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// getValidated loads a record and everything a consumer of it relies
// on: the stored pin, the current stored mapping (instance role), the
// canonical record bytes and the full reconstructed event history.
// Any inconsistency denies the read.
func (r *SQLiteAdmissionRepo) getValidated(ctx context.Context, q queryer, reservationID string) (*AdmissionRecord, []AdmissionEvent, error) {
	// The whole-database pin applies to reads as well as creates: a
	// legacy or corrupted database that mixes instances must be
	// refused on every CRUD path, not only on fresh creates.
	if err := r.checkDatabasePin(ctx, q); err != nil {
		return nil, nil, err
	}
	rec, err := r.loadBy(ctx, q, "reservation_id = ?", reservationID)
	if err != nil {
		return nil, nil, err
	}
	if err := r.checkPinned(rec); err != nil {
		return nil, nil, err
	}
	if err := r.verifyStoredMapping(rec); err != nil {
		return nil, nil, err
	}
	events, err := r.loadEvents(ctx, q, reservationID)
	if err != nil {
		return nil, nil, err
	}
	if err := validateHistory(rec, events); err != nil {
		return nil, nil, err
	}
	return rec, events, nil
}

// Create implements the idempotent reservation create of the contract.
func (r *SQLiteAdmissionRepo) Create(ctx context.Context, rec *AdmissionRecord, firstEvent AdmissionEvent) (*AdmissionRecord, error) {
	if rec.State != "" && rec.State != "reserved" {
		return nil, fmt.Errorf("storage: create requires the reserved state, got %q", rec.State)
	}
	if err := checkEpochSeconds(firstEvent.Created); err != nil {
		return nil, err
	}
	if !validEventKind(firstEvent.Kind) {
		return nil, fmt.Errorf("storage: invalid event kind %q", firstEvent.Kind)
	}
	if err := r.prepareLocal(rec); err != nil {
		return nil, err
	}
	var out *AdmissionRecord
	var outErr error
	err := r.inTx(ctx, func(ctx context.Context, conn queryer) error {
		// B2: a local database serves exactly one pinned instance. Any
		// foreign row already present denies every create before any
		// replay or write, so a second constructor identity can never
		// mix into the same database.
		if err := r.checkDatabasePin(ctx, conn); err != nil {
			return err
		}
		handleExisting := func(existing *AdmissionRecord) error {
			// The stored row is authoritative: verify its pin, its
			// current mapping and its reconstructed history before any
			// replay or conflict handling (the stored-parent pin of
			// B2). A foreign row is never returned or mutated here.
			if err := r.checkPinned(existing); err != nil {
				return err
			}
			if err := r.verifyStoredMapping(existing); err != nil {
				return err
			}
			events, err := r.loadEvents(ctx, conn, existing.ReservationID)
			if err != nil {
				return err
			}
			if err := validateHistory(existing, events); err != nil {
				return err
			}
			if r.role.local && existing.LocalUserID != rec.LocalUserID {
				// The order belongs to another local user of this
				// instance: deny without returning or mutating the
				// foreign row.
				outErr = ErrDigestConflict
				return nil
			}
			if existing.ObservationDigest == rec.ObservationDigest &&
				existing.RawContractHash == rec.RawContractHash {
				out = existing // idempotent replay: original record, no writes
				return nil
			}
			// Digest conflict: preserve the original, commit a conflict
			// event through the CAS protocol, report ErrDigestConflict.
			if _, err := validateEventAgainstRecord(&firstEvent, existing, 0, 1); err != nil {
				return err
			}
			ev := firstEvent
			ev.Kind = "order_digest_conflict"
			ev.ReservationID = existing.ReservationID
			ev.OrderID = existing.OrderID
			ev.PriorVersion = existing.Version
			ev.NewVersion = existing.Version + 1
			next := *existing
			next.Version = ev.NewVersion
			next.Updated = ev.Created
			if err := r.casUpdate(ctx, conn, &next, existing.Version); err != nil {
				return err
			}
			if err := r.insertEvent(ctx, conn, &ev); err != nil {
				return err
			}
			fresh, err := r.loadBy(ctx, conn, "reservation_id = ?", existing.ReservationID)
			if err != nil {
				return err
			}
			out = fresh // the committed view of the preserved original
			outErr = ErrDigestConflict
			return nil
		}
		// lookupExisting is the order_id probe: done=true when the order
		// already exists (its branch ran) or the probe failed.
		lookupExisting := func() (bool, error) {
			existing, err := r.loadBy(ctx, conn, "order_id = ?", rec.OrderID)
			if err == nil {
				return true, handleExisting(existing)
			}
			if err != ErrNotFound {
				return true, err
			}
			return false, nil
		}
		// The order probe is folded into the insert below; a fresh-path
		// validation failure first consults the probe so an existing
		// order still takes its own branch, exactly as when the probe ran
		// first (the validations are pure).
		if verr := func() error {
			// Fresh reservation: the first event must be the observation of
			// the record, and every digest recorded beside raw bytes must
			// be the sha256 of those exact bytes (the canonical fact
			// contract of DDL V2) — an unverifiable fact is never stored.
			if firstEvent.Kind != "observation" {
				return fmt.Errorf("storage: first event must be an observation, got %q", firstEvent.Kind)
			}
			if _, err := validateEventAgainstRecord(&firstEvent, rec, 0, 1); err != nil {
				return err
			}
			if err := validateRecordCanonical(rec); err != nil {
				return err
			}
			return nil
		}(); verr != nil {
			if done, err := lookupExisting(); done {
				return err
			}
			return verr
		}
		stored := *rec
		stored.State = "reserved"
		stored.ProviderSeen = 0
		stored.Version = 1
		stored.Created = firstEvent.Created
		stored.Updated = firstEvent.Created
		args := make([]any, len(r.role.columns))
		for i, col := range r.role.columns {
			args[i] = recordValue(&stored, col)
		}
		// Active-slot check folded into the insert: the row is written
		// only when no active row holds the slot (the partial unique
		// index stays the final guard). Inside BEGIN IMMEDIATE this is
		// the same authoritative check the separate COUNT(*) made, in one
		// statement: an occupied slot writes nothing and evaluates no
		// constraint, exactly as the pre-check returned before the insert.
		// The order probe is folded in as well: the row is written only
		// when neither the order nor an active slot exists; otherwise the
		// probe decides (existing order branch, else occupied slot).
		slotWhere, slotArgs := r.slotQuery(rec)
		insertIfFree := r.sqlText("insert-fresh", func() string {
			return fmt.Sprintf("INSERT INTO %s (%s) SELECT %s WHERE NOT EXISTS (SELECT 1 FROM %s WHERE order_id = ?) AND NOT EXISTS (SELECT 1 FROM %s WHERE %s)",
				r.role.table, strings.Join(r.role.columns, ", "), placeholders(len(r.role.columns)), r.role.table, r.role.table, slotWhere)
		})
		insArgs := append(append(args, rec.OrderID), slotArgs...)
		res, err := conn.ExecContext(ctx, insertIfFree, insArgs...)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil {
			return err
		} else if n == 0 {
			if done, err := lookupExisting(); done {
				return err
			}
			return ErrSlotOccupied
		}
		ev := firstEvent
		ev.ReservationID = stored.ReservationID
		ev.OrderID = stored.OrderID
		ev.PriorVersion = 0
		ev.NewVersion = 1
		if err := r.insertEvent(ctx, conn, &ev); err != nil {
			return err
		}
		// The row just inserted holds exactly these bound values (no
		// triggers, typed columns, same transaction under the writer
		// lock), so the committed view is rebuilt through the same scan
		// conversion instead of being read back.
		fresh, err := r.committedView(ctx, conn, &stored, nil, nil)
		if err != nil {
			return err
		}
		out = fresh
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, outErr
}

// slotQuery returns the active-slot predicate and args for rec.
func (r *SQLiteAdmissionRepo) slotQuery(rec *AdmissionRecord) (string, []any) {
	states := "'" + strings.Join(ActiveStates, "','") + "'"
	if r.role.local {
		return fmt.Sprintf("native_user_id = ? AND state IN (%s)", states),
			[]any{rec.NativeUserID}
	}
	return fmt.Sprintf("instance_id = ? AND local_user_id = ? AND state IN (%s)", states),
		[]any{rec.InstanceID, rec.LocalUserID}
}

// Get loads one record by reservation id, with the stored pin, the
// current mapping (instance role), the canonical record bytes and the
// reconstructed event history all verified: a record whose facts or
// past cannot be verified is not presented as authoritative.
func (r *SQLiteAdmissionRepo) Get(ctx context.Context, reservationID string) (*AdmissionRecord, error) {
	rec, _, err := r.getValidated(ctx, sqlQueryer{r.db}, reservationID)
	if err != nil {
		return nil, err
	}
	return rec, nil
}

// Transition applies mutate to the record at expectVersion and appends
// ev in the same transaction; any failure rolls both back.
//
// Beyond the CAS protocol, the transition is gated by the state
// contract: a terminal record has no outgoing transitions; the
// callback may only change State, ProviderSeen, ProviderSessionRef and
// the closure evidence pair, and provider_seen can never reset;
// binding a provider session and entering a terminal state both
// require the trusted evidence verifier (fail-closed when absent).
// The callback works on a deep copy of the record while every gate
// compares against an independent preimage snapshot; the transition
// must also follow the contract state graph, and a contract-shaped
// creating step must carry its idempotency reference.
// The returned record is the committed row re-read inside the
// transaction, never the callback's working copy.
func (r *SQLiteAdmissionRepo) Transition(ctx context.Context, reservationID string, expectVersion int64, ev AdmissionEvent, mutate func(*AdmissionRecord) error) (*AdmissionRecord, error) {
	if err := checkEpochSeconds(ev.Created); err != nil {
		return nil, err
	}
	if !validEventKind(ev.Kind) {
		return nil, fmt.Errorf("storage: invalid event kind %q", ev.Kind)
	}
	if err := validateEventFacts(&ev); err != nil {
		return nil, err
	}
	var out *AdmissionRecord
	err := r.inTx(ctx, func(ctx context.Context, conn queryer) error {
		cur, _, err := r.getValidated(ctx, conn, reservationID)
		if err != nil {
			return err
		}
		if cur.Version != expectVersion {
			return ErrVersionConflict
		}
		if IsTerminalState(cur.State) {
			// Terminal states are closed: no outgoing transitions,
			// regardless of slot occupancy or callback intent.
			return ErrTerminalClosed
		}
		facts, err := validateEventAgainstRecord(&ev, cur, expectVersion, expectVersion+1)
		if err != nil {
			return err
		}
		// The preimage is the repository's immutable baseline for
		// this transition: it is never handed to the callback or to
		// an external verifier, so no dereference write through the
		// working copy (or through a verifier's argument) can move
		// the baseline the gates compare against.
		preimage := cur.deepCopy()
		next := cur.deepCopy()
		if err := mutate(next); err != nil {
			return err
		}
		if err := checkImmutable(preimage, next); err != nil {
			return err
		}
		if !isStateIn(ActiveStates, next.State) && !IsTerminalState(next.State) {
			return fmt.Errorf("storage: invalid target state %q", next.State)
		}
		next.Version = expectVersion + 1
		next.Updated = ev.Created
		if next.ProviderSeen < preimage.ProviderSeen {
			// provider_seen is a one-way observation latch: once the
			// provider has been seen for this reservation, it cannot
			// be unseen.
			return ErrTransitionDenied
		}
		if !transitionAllowed(preimage.State, next.State) {
			// The state graph is enforced, not merely membership in
			// the state set: a reservation may not skip the
			// persisted creating state (the idempotency anchor) or
			// any other edge the contract table does not allow.
			return ErrTransitionDenied
		}
		if toState, present := factString(facts, "to_state"); present && toState == "creating" {
			// A contract-shaped creating step must carry the
			// persisted idempotency reference the provider POST
			// will be keyed on; a creating step without one is not
			// a valid lifecycle entry.
			ref, _ := factString(facts, "idempotency_ref")
			if !validReference(ref) {
				return ErrTransitionDenied
			}
		}
		if !strPtrEqual(preimage.ProviderSessionRef, next.ProviderSessionRef) {
			// Binding or rebinding a provider session is a trusted
			// evidence operation: the adapter must attest the new
			// session for this record, and unbinding is not offered.
			// The comparison is against the preimage, and the
			// verifier receives its own copy, so neither the
			// callback nor the verifier can move the baseline.
			if r.verifier == nil || next.ProviderSessionRef == nil {
				return ErrEvidenceUnverified
			}
			if err := r.verifier.VerifySessionRef(ctx, preimage.deepCopy(), *next.ProviderSessionRef); err != nil {
				return ErrEvidenceUnverified
			}
		}
		if IsTerminalState(next.State) {
			if ev.Kind != "closure" {
				return fmt.Errorf("storage: terminal state %q requires a closure event, got %q", next.State, ev.Kind)
			}
			if next.ClosureEvidenceRaw == nil || next.ClosureEvidenceDigest == nil {
				return fmt.Errorf("storage: terminal state %q requires the closure evidence pair", next.State)
			}
			if err := validateRecordCanonical(next); err != nil {
				return err
			}
			if err := r.verifyTerminalEvidence(ctx, preimage, next, ev.Created); err != nil {
				return err
			}
		}
		if err := r.casUpdate(ctx, conn, next, expectVersion); err != nil {
			return err
		}
		full := ev
		full.ReservationID = preimage.ReservationID
		full.OrderID = preimage.OrderID
		full.PriorVersion = expectVersion
		full.NewVersion = expectVersion + 1
		if err := r.insertEvent(ctx, conn, &full); err != nil {
			return err
		}
		// Committed view: casUpdate's columns from next, every other
		// column from the preimage read in this transaction.
		fresh, err := r.committedView(ctx, conn, preimage, next, r.casColumns())
		if err != nil {
			return err
		}
		out = fresh
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// AppendEvent appends one event whose PriorVersion must equal the
// record's actual current version; the version bump and the append are
// one transaction (event-version uniqueness alone is not continuity —
// the repository compares the live version, per the ACKed obligations).
// The record is loaded through the same validated path as Get, so a
// revoked mapping or a broken history denies the append as well.
func (r *SQLiteAdmissionRepo) AppendEvent(ctx context.Context, ev AdmissionEvent) (*AdmissionEvent, error) {
	if err := checkEpochSeconds(ev.Created); err != nil {
		return nil, err
	}
	if !validEventKind(ev.Kind) {
		return nil, fmt.Errorf("storage: invalid event kind %q", ev.Kind)
	}
	if err := validateEventFacts(&ev); err != nil {
		return nil, err
	}
	var out *AdmissionEvent
	err := r.inTx(ctx, func(ctx context.Context, conn queryer) error {
		cur, _, err := r.getValidated(ctx, conn, ev.ReservationID)
		if err != nil {
			return err
		}
		if ev.PriorVersion != cur.Version {
			return ErrVersionConflict
		}
		if _, err := validateEventAgainstRecord(&ev, cur, cur.Version, cur.Version+1); err != nil {
			return err
		}
		full := ev.deepCopy()
		full.OrderID = cur.OrderID
		full.NewVersion = ev.PriorVersion + 1
		next := *cur
		next.Version = full.NewVersion
		next.Updated = ev.Created
		if err := r.casUpdate(ctx, conn, &next, cur.Version); err != nil {
			return err
		}
		if err := r.insertEvent(ctx, conn, &full); err != nil {
			return err
		}
		out = &full
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// ListEvents returns the record's events in version order. The chain
// is validated against the record first (see Get): a history that does
// not reconstruct the record is reported, never silently listed.
func (r *SQLiteAdmissionRepo) ListEvents(ctx context.Context, reservationID string) ([]AdmissionEvent, error) {
	_, events, err := r.getValidated(ctx, sqlQueryer{r.db}, reservationID)
	if err != nil {
		return nil, err
	}
	return events, nil
}

// casColumns lists the columns casUpdate writes for this role.
func (r *SQLiteAdmissionRepo) casColumns() map[string]bool {
	cols := map[string]bool{"state": true, "provider_seen": true, "closure_evidence_raw": true,
		"closure_evidence_digest": true, "binding_revision": true, "version": true, "updated": true}
	if !r.role.local {
		cols["provider_session_ref"] = true
	}
	return cols
}

// echoRecord returns what loadBy would read for a row the transaction
// has just written: base's values, overridden by over's for the
// columns in written, passed through the same scan conversion.
func (r *SQLiteAdmissionRepo) echoRecord(base, over *AdmissionRecord, written map[string]bool) (*AdmissionRecord, error) {
	vals := make([]driver.Value, len(r.role.columns))
	for i, col := range r.role.columns {
		src := base
		if over != nil && written[col] {
			src = over
		}
		v, err := driver.DefaultParameterConverter.ConvertValue(recordValue(src, col))
		if err != nil {
			return nil, err
		}
		vals[i] = v
	}
	return r.scanRecord(valuesRow(vals))
}

// echoCheck, set by the package tests, makes every echoRecord use also
// read the row back and require both views to be identical, so the
// whole suite proves the read-back elimination changes nothing.
var echoCheck func(ctx context.Context, r *SQLiteAdmissionRepo, q queryer, echoed *AdmissionRecord) error

func (r *SQLiteAdmissionRepo) committedView(ctx context.Context, q queryer, base, over *AdmissionRecord, written map[string]bool) (*AdmissionRecord, error) {
	rec, err := r.echoRecord(base, over, written)
	if err != nil {
		return nil, err
	}
	if echoCheck != nil {
		if err := echoCheck(ctx, r, q, rec); err != nil {
			return nil, err
		}
	}
	return rec, nil
}

type valuesRow []driver.Value

func (v valuesRow) Scan(dest ...any) error {
	if len(dest) != len(v) {
		return fmt.Errorf("sql: expected %d destination arguments in Scan, not %d", len(v), len(dest))
	}
	for i, d := range dest {
		if err := scanValue(d, v[i]); err != nil {
			return fmt.Errorf("sql: Scan error on column index %d: %w", i, err)
		}
	}
	return nil
}
