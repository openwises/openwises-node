// registry.go ports onboarding.py's Registry: the instance onboarding
// saga (enroll → reconcile → publish, plus suspend, touch_publication
// and public_entry). The website wiring adapts its authority, DNS,
// verifier, publisher and tunnel implementations to the port
// interfaces here; the saga logic itself is fully ported.
package connectivity

import (
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"openwises/platform/internal/identity"
	"openwises/platform/internal/licensing"
	"openwises/platform/internal/storage"

	_ "modernc.org/sqlite"
)

// errRegistryPermission marks PermissionError-class refusals (distinct
// from ErrCredentials: these are authorization refusals, not credential
// failures). Messages mirror the Python messages where pinned.
var errRegistryPermission = errors.New("registry permission denied")

func registryPerm(msg string) error {
	return fmt.Errorf("%w: %s", errRegistryPermission, msg)
}

var onboardingZonePattern = regexp.MustCompile(`^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)

// AuthoritySnapshot is the owner-binding snapshot live() validates.
type AuthoritySnapshot struct {
	Status         string
	EntitlementEnd int64
	Revision       int64
	Binding        *licensing.Binding
}

// RegistryAuthority adapts the website's authority source.
type RegistryAuthority interface {
	Snapshot(instanceID string) (*AuthoritySnapshot, error)
}

// DNSPort adapts the website's DNS record reconciliation.
type DNSPort interface {
	Ensure(hostname, target, operation string) error
}

// ProofVerifierPort adapts the website's HTTPS proof check.
type ProofVerifierPort interface {
	Check(row map[string]any, challenge string) (map[string]any, error)
}

// PublisherPort adapts the website's network publication.
type PublisherPort interface {
	Publish(instanceID, hostname, operation string, checked int64) error
	Withdraw(instanceID, operation string) error
}

// TunnelPort adapts the website's connector tunnel readiness check.
type TunnelPort interface {
	Ensure(row map[string]any, operation string) (map[string]any, error)
}

// ReconcilePorts bundles reconcile's per-call ports (Python passes
// dns, verifier, publisher, tunnel=None as arguments, not Registry
// fields).
type ReconcilePorts struct {
	DNS       DNSPort
	Verifier  ProofVerifierPort
	Publisher PublisherPort
	Tunnel    TunnelPort
}

// Registry ports onboarding.Registry. Methods serialize DB access with
// a mutex over a single-connection *sql.DB, mirroring Python's
// per-call connection + BEGIN IMMEDIATE for this single-writer store.
type Registry struct {
	mu            sync.Mutex
	db            *sql.DB
	dialect       storage.Dialect
	dbPath        string
	zone          string
	authority     RegistryAuthority
	clock         func() int64
	enabled       bool
	routeMode     string
	visibility    func(string) bool
	countryLookup CountryLookup
	logf          func(format string, args ...any)
}

// NewRegistry validates the zone and route mode exactly as Python's
// __init__ does. The clock defaults to wall seconds.
func NewRegistry(dbPath, zone string, authority RegistryAuthority, clock func() int64, enabled bool, routeMode string, visibility func(string) bool, countryLookup CountryLookup) (*Registry, error) {
	if !onboardingZonePattern.MatchString(zone) {
		return nil, fmt.Errorf("canonical DNS zone required")
	}
	if routeMode != "direct" && routeMode != "tunnel" {
		return nil, fmt.Errorf("explicit supported route required")
	}
	db, err := sql.Open("sqlite", "file:"+dbPath+"?_pragma=busy_timeout(5000)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	return newRegistry(db, storage.DialectSQLite, dbPath, zone, authority, clock, enabled, routeMode, visibility, countryLookup), nil
}

// NewRegistryPostgres is NewRegistry over an already opened PostgreSQL
// handle (search_path pinned to the registry schema by the caller, see
// storage.OpenPostgresSQL). The saga code is shared; only placeholder
// style and the Initialize DDL differ. The registry takes ownership of
// db (Close closes it).
func NewRegistryPostgres(db *sql.DB, zone string, authority RegistryAuthority, clock func() int64, enabled bool, routeMode string, visibility func(string) bool, countryLookup CountryLookup) (*Registry, error) {
	if !onboardingZonePattern.MatchString(zone) {
		return nil, fmt.Errorf("canonical DNS zone required")
	}
	if routeMode != "direct" && routeMode != "tunnel" {
		return nil, fmt.Errorf("explicit supported route required")
	}
	if db == nil {
		return nil, fmt.Errorf("postgres registry handle required")
	}
	return newRegistry(db, storage.DialectPostgres, "", zone, authority, clock, enabled, routeMode, visibility, countryLookup), nil
}

func newRegistry(db *sql.DB, dialect storage.Dialect, dbPath, zone string, authority RegistryAuthority, clock func() int64, enabled bool, routeMode string, visibility func(string) bool, countryLookup CountryLookup) *Registry {
	if clock == nil {
		clock = func() int64 { return time.Now().Unix() }
	}
	return &Registry{
		db: db, dialect: dialect, dbPath: dbPath, zone: zone, authority: authority, clock: clock,
		enabled: enabled, routeMode: routeMode, visibility: visibility,
		countryLookup: countryLookup,
	}
}

// Dialect reports the registry's backend dialect.
func (r *Registry) Dialect() storage.Dialect { return r.dialect }

func (r *Registry) exec(query string, args ...any) (sql.Result, error) {
	return r.db.Exec(storage.Rebind(r.dialect, query), args...)
}

func (r *Registry) queryRow(query string, args ...any) *sql.Row {
	return r.db.QueryRow(storage.Rebind(r.dialect, query), args...)
}

// Initialize ports Registry.initialize: the table plus the
// network_fingerprint ALTER-if-missing.
// SetLogger installs the reconcile failure logger. Production
// wiring passes the process logger; a nil logger stays silent.
// Failure lines carry only the instance ID, the saga step and the
// (class-string) error — never credentials or envelopes.
func (r *Registry) SetLogger(logf func(format string, args ...any)) {
	r.logf = logf
}

func (r *Registry) log(format string, args ...any) {
	if r.logf != nil {
		r.logf(format, args...)
	}
}

// stepError attributes a reconcile failure to the saga step that
// raised it, so logs and the failure classification name the step
// instead of surfacing a bare provider error.
type stepError struct {
	step string
	err  error
}

func (e *stepError) Error() string { return e.step + ": " + e.err.Error() }
func (e *stepError) Unwrap() error { return e.err }

func stepErr(step string, err error) error {
	if err == nil {
		return nil
	}
	return &stepError{step: step, err: err}
}

func stepOf(err error) string {
	var se *stepError
	if errors.As(err, &se) {
		return se.step
	}
	return "unknown"
}

// tunnelAuthorityRefusal marks one of the three decisive refusals
// the internal tunnel authority (hub.TunnelBroker.Ensure) raises from
// its own consent/device/binding checks (Q19/CW02). Only the broker
// marks, only at its internal production points, and it isolates
// every provider error below a private wrapper, so a marker returned
// by a provider is never the direct tunnel_ensure cause.
type tunnelAuthorityRefusal struct{ pe *identity.PairingError }

func (e *tunnelAuthorityRefusal) Error() string { return e.pe.Error() }
func (e *tunnelAuthorityRefusal) Unwrap() error { return e.pe }

// MarkTunnelAuthorityRefusal returns err marked as a decisive tunnel
// authority refusal when err is exactly an *identity.PairingError
// with status 403 and a closed-set code; any other value is returned
// unchanged. The refusal text and status are never changed.
func MarkTunnelAuthorityRefusal(err error) error {
	pe, ok := err.(*identity.PairingError)
	if !ok || pe == nil || pe.Status != 403 {
		return err
	}
	switch pe.Code {
	case "network_consent_required", "device_revoked", "binding_changed":
		return &tunnelAuthorityRefusal{pe: pe}
	}
	return err
}

// isTunnelAuthorityRefusal reports whether a reconcileInner error is
// a marked refusal raised directly by the tunnel_ensure step. Wrapped
// or nested markers, other steps and unmarked errors are not.
func isTunnelAuthorityRefusal(err error) bool {
	se, ok := err.(*stepError)
	if !ok || se.step != "tunnel_ensure" {
		return false
	}
	m, ok := se.err.(*tunnelAuthorityRefusal)
	return ok && m != nil && m.pe != nil
}

// registryPostgresDDL is the PostgreSQL form of the onboarding table
// (the shape cmd/migrate-pg derives from registry.db: INTEGER ->
// BIGINT, network_fingerprint included).
const registryPostgresDDL = `CREATE TABLE IF NOT EXISTS onboarding(
		instance_id TEXT PRIMARY KEY, owner_id TEXT NOT NULL,
		order_id TEXT NOT NULL, license_id TEXT NOT NULL,
		hostname TEXT UNIQUE NOT NULL, generation BIGINT NOT NULL,
		revision BIGINT NOT NULL, route TEXT NOT NULL, target TEXT,
		state TEXT NOT NULL, checked_at BIGINT,
		last_seen BIGINT NOT NULL, consent BIGINT NOT NULL,
		network_fingerprint TEXT NOT NULL DEFAULT '')`

func (r *Registry) Initialize() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.dialect == storage.DialectPostgres {
		if _, err := r.db.Exec(registryPostgresDDL); err != nil {
			return err
		}
		for _, ddl := range []string{
			`ALTER TABLE onboarding ADD COLUMN IF NOT EXISTS network_fingerprint TEXT NOT NULL DEFAULT ''`,
			`ALTER TABLE onboarding ADD COLUMN IF NOT EXISTS tunnel_unready_count BIGINT NOT NULL DEFAULT 0`,
			`ALTER TABLE onboarding ADD COLUMN IF NOT EXISTS tunnel_unready_since BIGINT NOT NULL DEFAULT 0`,
			`ALTER TABLE onboarding ADD COLUMN IF NOT EXISTS country TEXT NOT NULL DEFAULT ''`,
			`ALTER TABLE onboarding ADD COLUMN IF NOT EXISTS previous_hostname TEXT NOT NULL DEFAULT ''`,
		} {
			if _, err := r.db.Exec(ddl); err != nil {
				return err
			}
		}
		return nil
	}
	_, err := r.db.Exec(`CREATE TABLE IF NOT EXISTS onboarding(
		instance_id TEXT PRIMARY KEY, owner_id TEXT NOT NULL,
		order_id TEXT NOT NULL, license_id TEXT NOT NULL,
		hostname TEXT UNIQUE NOT NULL, generation INTEGER NOT NULL,
		revision INTEGER NOT NULL, route TEXT NOT NULL, target TEXT,
		state TEXT NOT NULL, checked_at INTEGER,
		last_seen INTEGER NOT NULL, consent INTEGER NOT NULL)`)
	if err != nil {
		return err
	}
	rows, err := r.db.Query(`PRAGMA table_info(onboarding)`)
	if err != nil {
		return err
	}
	present := map[string]bool{}
	for rows.Next() {
		var cid int
		var name, typ string
		var notnull int
		var dflt any
		var pk int
		if err := rows.Scan(&cid, &name, &typ, &notnull, &dflt, &pk); err != nil {
			rows.Close()
			return err
		}
		present[name] = true
	}
	rows.Close()
	if rows.Err() != nil {
		return rows.Err()
	}
	for _, col := range []struct{ name, ddl string }{
		{"network_fingerprint", `ALTER TABLE onboarding ADD COLUMN network_fingerprint TEXT NOT NULL DEFAULT ''`},
		{"tunnel_unready_count", `ALTER TABLE onboarding ADD COLUMN tunnel_unready_count INTEGER NOT NULL DEFAULT 0`},
		{"tunnel_unready_since", `ALTER TABLE onboarding ADD COLUMN tunnel_unready_since INTEGER NOT NULL DEFAULT 0`},
		{"country", `ALTER TABLE onboarding ADD COLUMN country TEXT NOT NULL DEFAULT ''`},
		{"previous_hostname", `ALTER TABLE onboarding ADD COLUMN previous_hostname TEXT NOT NULL DEFAULT ''`},
	} {
		if present[col.name] {
			continue
		}
		if _, err := r.db.Exec(col.ddl); err != nil {
			return err
		}
	}
	return nil
}

func (r *Registry) live(instanceID, ownerID string, now int64) (*AuthoritySnapshot, error) {
	snap, _, err := r.liveClassified(instanceID, ownerID, now)
	return snap, err
}

// liveClassified is live with the F3-a positional verdict: Deny only at
// its own registryPerm refusal; a Snapshot error is Unclassified.
func (r *Registry) liveClassified(instanceID, ownerID string, now int64) (*AuthoritySnapshot, Verdict, error) {
	snap, err := r.authority.Snapshot(instanceID)
	if err != nil {
		return nil, VerdictUnclassified, err
	}
	if snap == nil || snap.Status != "active" || snap.EntitlementEnd <= now ||
		snap.Binding == nil || snap.Binding.InstanceID != instanceID ||
		snap.Binding.OwnerID != ownerID {
		return nil, VerdictDeny, registryPerm("Existing active owner binding required")
	}
	return snap, VerdictUnclassified, nil
}

func (r *Registry) getRow(instanceID string) (map[string]any, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	row := r.queryRow(`SELECT instance_id, owner_id, order_id, license_id,
		hostname, generation, revision, route, target, state, checked_at,
		last_seen, consent, network_fingerprint FROM onboarding
		WHERE instance_id = ?`, instanceID)
	var ownerID, orderID, licenseID, hostname, route, state, fingerprint string
	var generation, revision, lastSeen, consent int64
	var target sql.NullString
	var checkedAt sql.NullInt64
	var id string
	err := row.Scan(&id, &ownerID, &orderID, &licenseID, &hostname,
		&generation, &revision, &route, &target, &state, &checkedAt,
		&lastSeen, &consent, &fingerprint)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	out := map[string]any{
		"instance_id": id, "owner_id": ownerID, "order_id": orderID,
		"license_id": licenseID, "hostname": hostname,
		"generation": generation, "revision": revision, "route": route,
		"state": state, "last_seen": lastSeen, "consent": consent,
		"network_fingerprint": fingerprint,
	}
	if target.Valid {
		out["target"] = target.String
	} else {
		out["target"] = nil
	}
	if checkedAt.Valid {
		out["checked_at"] = checkedAt.Int64
	} else {
		out["checked_at"] = nil
	}
	var previous string
	if err := r.queryRow(`SELECT previous_hostname FROM onboarding WHERE instance_id = ?`, instanceID).Scan(&previous); err == nil && previous != "" {
		out["previous_hostname"] = previous
	}
	return out, nil
}

// Row returns the onboarding row of an instance (nil when absent).
func (r *Registry) Row(instanceID string) (map[string]any, error) { return r.getRow(instanceID) }

// Country is the listing country stored at allocation ("" when unknown;
// rows allocated before 2026-11-13 carry it only in an n<cc><hex> name).
func (r *Registry) Country(instanceID string) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var country string
	err := r.queryRow(`SELECT country FROM onboarding WHERE instance_id = ?`, instanceID).Scan(&country)
	if err == sql.ErrNoRows {
		return "", nil
	}
	return country, err
}

// MoveHostname moves an instance from its n<cc><hex> name to its own
// ows<hex> name (HostnameMove), keeping the old one as previous_hostname
// and the country it carried. Done (nil) when the row already moved.
func (r *Registry) MoveHostname(instanceID, oldHostname, newHostname string) error {
	if !HostnameMove(oldHostname, newHostname, r.zone) {
		return fmt.Errorf("hostname move %s -> %s not allowed", oldHostname, newHostname)
	}
	country := "xx"
	if c := oldHostname[1:3]; Countries[c] {
		country = c
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	res, err := r.exec(`UPDATE onboarding SET hostname = ?, previous_hostname = ?,
		country = CASE WHEN country = '' THEN ? ELSE country END
		WHERE instance_id = ? AND hostname = ?`, newHostname, oldHostname, country, instanceID, oldHostname)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 1 {
		return nil
	}
	var current string
	if err := r.queryRow(`SELECT hostname FROM onboarding WHERE instance_id = ?`, instanceID).Scan(&current); err != nil {
		return err
	}
	if current == newHostname {
		return nil
	}
	return fmt.Errorf("hostname move: instance has %s", current)
}

// ClearPreviousHostname forgets the pre-move name once it is retired.
func (r *Registry) ClearPreviousHostname(instanceID string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	_, err := r.exec(`UPDATE onboarding SET previous_hostname = '' WHERE instance_id = ?`, instanceID)
	return err
}

func toNullString(v any) sql.NullString {
	if s, ok := v.(string); ok && s != "" {
		return sql.NullString{String: s, Valid: true}
	}
	return sql.NullString{}
}

func toNullInt(v any) sql.NullInt64 {
	switch n := v.(type) {
	case int64:
		return sql.NullInt64{Int64: n, Valid: true}
	case int:
		return sql.NullInt64{Int64: int64(n), Valid: true}
	}
	return sql.NullInt64{}
}

// Enroll ports Registry.enroll. It is EnrollClassified without the
// verdict; its return values and logs are unchanged.
func (r *Registry) Enroll(instanceID, authenticatedOwner string, local []string, routerWAN, observedEgress *string, consent bool) (map[string]any, error) {
	row, _, err := r.EnrollClassified(instanceID, authenticatedOwner, local, routerWAN, observedEgress, consent)
	return row, err
}

// EnrollClassified is Enroll plus the F3-a positional Verdict (#28):
// Deny at the disabled, live() and reassignment/rollback refusals,
// NonAuthority only at the AssessNetwork error, Unclassified elsewhere.
func (r *Registry) EnrollClassified(instanceID, authenticatedOwner string, local []string, routerWAN, observedEgress *string, consent bool) (map[string]any, Verdict, error) {
	if !r.enabled {
		return nil, VerdictDeny, registryPerm("Onboarding disabled")
	}
	now := r.clock()
	snap, verdict, err := r.liveClassified(instanceID, authenticatedOwner, now)
	if err != nil {
		return nil, verdict, err
	}
	assessment, err := AssessNetwork(local, observedEgress, routerWAN)
	if err != nil {
		return nil, VerdictNonAuthority, err
	}
	sorted := append([]NetworkCandidate(nil), assessment.PublicCandidates...)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].Family != sorted[j].Family {
			return sorted[i].Family > sorted[j].Family
		}
		return sorted[i].Canonical < sorted[j].Canonical
	})
	var chosen *NetworkCandidate
	if len(sorted) > 0 {
		chosen = &sorted[0]
	}
	route := ""
	var target *string
	switch r.routeMode {
	case "tunnel":
		route = "tunnel"
	case "direct":
		if chosen != nil {
			route = "direct"
			target = &chosen.Canonical
		} else {
			route = "tunnel_required"
		}
	}
	var fp strings.Builder
	fp.WriteString("[")
	for i, c := range assessment.PublicCandidates {
		if i > 0 {
			fp.WriteString(",")
		}
		fp.WriteString("[" + strconv.Itoa(c.Family) + "," + pyJSONString(c.Canonical) + "]")
	}
	fp.WriteString("]")
	fingerprint := sha256Hex([]byte(fp.String()))
	consentInt := int64(0)
	if consent {
		consentInt = 1
	}

	row, err := r.getRow(instanceID)
	if err != nil {
		return nil, VerdictUnclassified, err
	}
	if row != nil {
		if row["owner_id"] != snap.Binding.OwnerID ||
			row["order_id"] != snap.Binding.OrderID ||
			row["license_id"] != snap.Binding.LicenseID {
			return nil, VerdictDeny, registryPerm("Reassignment or rollback denied")
		}
		if now < row["last_seen"].(int64) {
			return nil, VerdictDeny, registryPerm("Reassignment or rollback denied")
		}
		if snap.Revision < row["revision"].(int64) {
			return nil, VerdictDeny, registryPerm("Reassignment or rollback denied")
		}
		targetStr, _ := row["target"].(string)
		newTarget := ""
		if target != nil {
			newTarget = *target
		}
		changed := route != row["route"].(string) || newTarget != targetStr ||
			snap.Revision != row["revision"].(int64) ||
			consentInt != row["consent"].(int64) ||
			fingerprint != row["network_fingerprint"].(string)
		generation := row["generation"].(int64)
		if changed {
			generation++
		}
		state := row["state"].(string)
		if changed {
			state = "reserved"
		}
		var checkedAt any
		if !changed {
			checkedAt = row["checked_at"]
		}
		r.mu.Lock()
		_, err = r.exec(`UPDATE onboarding SET route = ?, target = ?,
			revision = ?, consent = ?, network_fingerprint = ?,
			generation = ?, state = ?, checked_at = ?, last_seen = ?
			WHERE instance_id = ?`,
			route, toNullString(newTarget), snap.Revision, consentInt,
			fingerprint, generation, state, toNullInt(checkedAt), now, instanceID)
		r.mu.Unlock()
		if err != nil {
			return nil, VerdictUnclassified, err
		}
		out, err := r.getRow(instanceID)
		return out, VerdictUnclassified, err
	}

	country := NewCountry(instanceID, r.countryLookup, now)
	hostname := NewHostname(os.Getenv("OPENWISES_NODE_HOSTNAME_STYLE"), country, r.zone)
	r.mu.Lock()
	_, err = r.exec(`INSERT INTO onboarding(instance_id, owner_id, order_id,
		license_id, hostname, generation, revision, route, target, state,
		checked_at, last_seen, consent, network_fingerprint)
		VALUES(?, ?, ?, ?, ?, 1, ?, ?, ?, 'reserved', NULL, ?, ?, ?)`,
		instanceID, snap.Binding.OwnerID, snap.Binding.OrderID,
		snap.Binding.LicenseID, hostname, snap.Revision, route,
		toNullString(func() string {
			if target != nil {
				return *target
			}
			return ""
		}()), now, consentInt, fingerprint)
	r.mu.Unlock()
	if err != nil {
		return nil, VerdictUnclassified, err
	}
	// The listing country no longer has to be read back from the name
	// (ows<hex> names carry none).
	r.mu.Lock()
	_, err = r.exec(`UPDATE onboarding SET country = ? WHERE instance_id = ?`, country, instanceID)
	r.mu.Unlock()
	if err != nil {
		return nil, VerdictUnclassified, err
	}
	out, err := r.getRow(instanceID)
	return out, VerdictUnclassified, err
}

// Reconcile ports Registry.reconcile, with one deliberate
// deviation in the failure classification (round 11; see
// GO-CUTOVER-GAP-20261104.md). Python's except-branch withdraws on
// any inner failure, but its production system never lets a
// transient failure clear a live publication: the B1 steady
// shortcut keeps unchanged publications out of the full chain, its
// registry and provider state are the live ones, and a withdraw
// whose operation no longer matches is a no-op in the real
// directory adapter — so the only Python scenario that actually
// clears the flag on an inner failure is a live publication hit by
// a step error, which is exactly what took both pilots off
// /network/ at the round-10 flip (there the error was permanent:
// a stale registry table whose hostnames could never match the
// provider state). The roads that express a decision keep
// Python's behavior — no consent or an invalid route withdraws as
// "unpublished", a tunnel that affirmatively reports
// not-connected withdraws as "awaiting_connector" once sustained
// (#27: earlier answers are "tunnel_degraded", no withdraw), and an
// authority-class failure withdraws because revocation must win.
// A step failure that proves nothing about the instance (provider,
// DNS, proof or network errors) only resets the row to 'reserved'
// — the freshness gates close at once — and returns "retry" with
// the publication flag untouched; the queue retries with the same
// operation ID. Every failure path logs the instance, the step
// and the error (the Python loop logged none of this, which is
// what made the round-10 regression undiagnosable from the
// journal).
func (r *Registry) Reconcile(instanceID, owner string, ports ReconcilePorts) (string, error) {
	state, _, err := r.ReconcileClassified(instanceID, owner, ports)
	return state, err
}

// ReconcileClassified is Reconcile plus the F3-a positional Verdict
// (#28). Deny at the disabled, live(), missing/stale registration and
// binding-mismatch pre-checks, at the consent=0 withdraw, and in the
// inner authority branch (including its "retry", nil result; decided
// before the cleanup outcome). NonAuthority for the transient "retry",
// nil result. Unclassified everywhere else. The authority test itself
// is unchanged.
func (r *Registry) ReconcileClassified(instanceID, owner string, ports ReconcilePorts) (string, Verdict, error) {
	if !r.enabled {
		return "", VerdictDeny, registryPerm("Onboarding disabled")
	}
	now := r.clock()
	snap, verdict, err := r.liveClassified(instanceID, owner, now)
	if err != nil {
		r.log("reconcile %s: pre-check authority: %v", instanceID, err)
		return "", verdict, err
	}
	row, err := r.getRow(instanceID)
	if err != nil {
		r.log("reconcile %s: pre-check row load: %v", instanceID, err)
		return "", VerdictUnclassified, err
	}
	if row == nil || now < row["last_seen"].(int64) ||
		row["revision"].(int64) != snap.Revision {
		err := registryPerm("Missing or stale registration")
		r.log("reconcile %s: pre-check: %v", instanceID, err)
		return "", VerdictDeny, err
	}
	if row["owner_id"] != snap.Binding.OwnerID ||
		row["order_id"] != snap.Binding.OrderID ||
		row["license_id"] != snap.Binding.LicenseID {
		err := registryPerm("Binding mismatch")
		r.log("reconcile %s: pre-check: %v", instanceID, err)
		return "", VerdictDeny, err
	}
	operation := sha256Hex([]byte(instanceID + ":" + strconv.FormatInt(row["generation"].(int64), 10)))
	consent := row["consent"].(int64) == 1
	route := row["route"].(string)
	if !consent || (route != "direct" && route != "tunnel") {
		consentVerdict := VerdictUnclassified
		if !consent {
			consentVerdict = VerdictDeny
		}
		r.log("reconcile %s: consent=%v route=%q, withdrawing (unpublished)", instanceID, consent, route)
		if err := ports.Publisher.Withdraw(instanceID, operation); err != nil {
			return "", consentVerdict, err
		}
		return "unpublished", consentVerdict, nil
	}
	result, err := r.reconcileInner(instanceID, owner, row, snap, ports, now, operation)
	if err != nil {
		step := stepOf(err)
		if errors.Is(err, errRegistryPermission) || isTunnelAuthorityRefusal(err) {
			// Authority class: the binding stopped being live or
			// changed mid-flight; revocation must win, as in
			// Python. The Deny is decided here, before the cleanup
			// outcome; a cleanup panic keeps it (cleanupAfterDeny).
			r.log("reconcile %s: step %s authority failure, withdrawing: %v", instanceID, step, err)
			if werr := cleanupAfterDeny(func() error { return ports.Publisher.Withdraw(instanceID, operation) }); werr != nil {
				return "", VerdictDeny, werr
			}
			if uerr := cleanupAfterDeny(func() error { return r.updateReserved(instanceID) }); uerr != nil {
				return "", VerdictDeny, uerr
			}
			return "retry", VerdictDeny, nil
		}
		// Transient class: the failure proves nothing about the
		// instance, so the publication flag stays; the row resets
		// to 'reserved' and the queue retries.
		r.log("reconcile %s: step %s failed, retry without withdraw: %v", instanceID, step, err)
		if uerr := r.updateReserved(instanceID); uerr != nil {
			return "", VerdictUnclassified, uerr
		}
		return "retry", VerdictNonAuthority, nil
	}
	return result, VerdictUnclassified, nil
}

func (r *Registry) updateReserved(instanceID string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	_, err := r.exec(`UPDATE onboarding SET state = 'reserved',
		checked_at = NULL WHERE instance_id = ?`, instanceID)
	return err
}

func (r *Registry) updatePublished(instanceID string, checked int64) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	_, err := r.exec(`UPDATE onboarding SET state = 'published',
		checked_at = ?, last_seen = ? WHERE instance_id = ?`,
		checked, checked, instanceID)
	return err
}

// Tunnel flap guard (#27). A tunnel that reports not-connected only
// withdraws the publication once the not-ready answers are sustained:
// at least TunnelUnreadyWithdrawCount consecutive answers AND the first
// of them at least TunnelUnreadyWithdrawWindow seconds old. Earlier
// answers return "tunnel_degraded" and leave the publication flag as
// is (the row still resets to 'reserved', so PublicEntry's freshness
// gate closes exactly as for a transient failure). The streak lives in
// the onboarding row (tunnel_unready_count, tunnel_unready_since), so a
// process restart keeps it; any ready answer resets it. A clock that
// went backwards (now < since) counts as "window not elapsed" and the
// streak is kept, never reset. A storage error on the streak is a
// tunnel_streak step error, which ReconcileClassified treats like every
// other non-authority step error: no withdraw, no publish, row reset
// to 'reserved', result "retry" (the queue retries with backoff).
const (
	TunnelUnreadyWithdrawCount  = 3
	TunnelUnreadyWithdrawWindow = int64(10 * 60)
)

// tunnelUnreadySustained reports whether a not-ready streak may withdraw.
func tunnelUnreadySustained(count, since, now int64) bool {
	if count < TunnelUnreadyWithdrawCount || since <= 0 || now < since {
		return false
	}
	return now-since >= TunnelUnreadyWithdrawWindow
}

// recordTunnelUnready adds one not-ready answer to the instance's
// streak (starting it at now when there is none) and returns the
// stored streak.
func (r *Registry) recordTunnelUnready(instanceID string, now int64) (int64, int64, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	res, err := r.exec(`UPDATE onboarding SET
		tunnel_unready_since = CASE WHEN tunnel_unready_count = 0 THEN ? ELSE tunnel_unready_since END,
		tunnel_unready_count = tunnel_unready_count + 1
		WHERE instance_id = ?`, now, instanceID)
	if err != nil {
		return 0, 0, err
	}
	if n, err := res.RowsAffected(); err != nil {
		return 0, 0, err
	} else if n != 1 {
		return 0, 0, fmt.Errorf("tunnel streak row missing")
	}
	var count, since int64
	if err := r.queryRow(`SELECT tunnel_unready_count, tunnel_unready_since
		FROM onboarding WHERE instance_id = ?`, instanceID).Scan(&count, &since); err != nil {
		return 0, 0, err
	}
	return count, since, nil
}

func (r *Registry) resetTunnelUnready(instanceID string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	_, err := r.exec(`UPDATE onboarding SET tunnel_unready_count = 0,
		tunnel_unready_since = 0 WHERE instance_id = ?`, instanceID)
	return err
}

// reconcileInner is the try body. The tunnel readiness gate replaces
// the DNS gate for tunnel routes; both routes then share the
// challenge → proof → authority re-check → publish tail. Every
// error return carries its step (see stepError).
func (r *Registry) reconcileInner(instanceID, owner string, row map[string]any, snap *AuthoritySnapshot, ports ReconcilePorts, now int64, operation string) (string, error) {
	route := row["route"].(string)
	hostname := row["hostname"].(string)
	if route == "tunnel" {
		if ports.Tunnel == nil {
			return "", stepErr("tunnel_ensure", fmt.Errorf("tunnel required"))
		}
		ready, err := ports.Tunnel.Ensure(row, operation)
		if err != nil {
			return "", stepErr("tunnel_ensure", err)
		}
		readyVal, ok := ready["ready"]
		if len(ready) != 1 || !ok || readyVal != true {
			count, since, err := r.recordTunnelUnready(instanceID, now)
			if err != nil {
				return "", stepErr("tunnel_streak", err)
			}
			if !tunnelUnreadySustained(count, since, now) {
				// One not-ready answer (connector restart, network
				// blip) proves nothing yet: keep the publication,
				// close the freshness gates like the transient
				// class does, and let the queue retry.
				r.log("reconcile %s: tunnel not connected (%d in a row), keeping publication (tunnel_degraded)", instanceID, count)
				if err := r.updateReserved(instanceID); err != nil {
					return "", err
				}
				return "tunnel_degraded", nil
			}
			r.log("reconcile %s: tunnel not connected (%d in a row since %d), withdrawing (awaiting_connector)", instanceID, count, since)
			if err := ports.Publisher.Withdraw(instanceID, operation); err != nil {
				return "", err
			}
			if err := r.updateReserved(instanceID); err != nil {
				return "", err
			}
			return "awaiting_connector", nil
		}
		if err := r.resetTunnelUnready(instanceID); err != nil {
			return "", stepErr("tunnel_streak", err)
		}
	} else {
		target, _ := row["target"].(string)
		if target == "" {
			return "", stepErr("dns_ensure", fmt.Errorf("direct target required"))
		}
		if err := ports.DNS.Ensure(hostname, target, operation); err != nil {
			return "", stepErr("dns_ensure", err)
		}
	}
	challenge := tokenURLSafe(32)
	proof, err := ports.Verifier.Check(row, challenge)
	if err != nil {
		return "", stepErr("proof_check", err)
	}
	checked := r.clock()
	if !proofMatches(proof, instanceID, hostname, row["generation"].(int64), challenge) ||
		checked-now < 0 || checked-now > 10 {
		return "", stepErr("proof_check", fmt.Errorf("proof mismatch"))
	}
	current, err := r.live(instanceID, owner, checked)
	if err != nil {
		return "", stepErr("authority_recheck", err)
	}
	// Python compares the whole snapshot object; any field change is
	// an authority change.
	if current.Status != snap.Status ||
		current.EntitlementEnd != snap.EntitlementEnd ||
		current.Revision != snap.Revision ||
		current.Binding.OwnerID != snap.Binding.OwnerID ||
		current.Binding.OrderID != snap.Binding.OrderID ||
		current.Binding.LicenseID != snap.Binding.LicenseID ||
		current.Binding.InstanceID != snap.Binding.InstanceID {
		return "", stepErr("authority_recheck", registryPerm("Authority changed"))
	}
	if err := ports.Publisher.Publish(instanceID, hostname, operation, checked); err != nil {
		return "", stepErr("publish", err)
	}
	if err := r.updatePublished(instanceID, checked); err != nil {
		return "", stepErr("mark_published", err)
	}
	return "published", nil
}

func proofMatches(proof map[string]any, instanceID, hostname string, generation int64, challenge string) bool {
	if len(proof) != 5 {
		return false
	}
	if proof["instance_id"] != instanceID || proof["hostname"] != hostname ||
		proof["challenge"] != challenge {
		return false
	}
	httpsOK, ok := proof["https_ok"].(bool)
	if !ok || !httpsOK {
		return false
	}
	switch g := proof["generation"].(type) {
	case int64:
		return g == generation
	case int:
		return int64(g) == generation
	case float64:
		return g == float64(generation)
	}
	return false
}

func tokenURLSafe(n int) string {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString(buf)
}

// Suspend ports Registry.suspend: a missing row is a silent no-op.
func (r *Registry) Suspend(instanceID, owner string) error {
	if !r.enabled {
		return registryPerm("Onboarding disabled")
	}
	row, err := r.getRow(instanceID)
	if err != nil {
		return err
	}
	if row == nil {
		return nil
	}
	if row["owner_id"] != owner {
		return registryPerm("Owner mismatch")
	}
	return r.updateReserved(instanceID)
}

// TouchPublication ports Registry.touch_publication: the B1 steady
// state. A nil map is False; a row map is the refreshed row.
func (r *Registry) TouchPublication(instanceID, owner string) (map[string]any, error) {
	if !r.enabled {
		return nil, registryPerm("Onboarding disabled")
	}
	now := r.clock()
	snap, err := r.live(instanceID, owner, now)
	if err != nil {
		return nil, err
	}
	row, err := r.getRow(instanceID)
	if err != nil {
		return nil, err
	}
	if row == nil || now < row["last_seen"].(int64) ||
		row["revision"].(int64) != snap.Revision ||
		row["owner_id"] != snap.Binding.OwnerID ||
		row["order_id"] != snap.Binding.OrderID ||
		row["license_id"] != snap.Binding.LicenseID ||
		row["consent"].(int64) != 1 ||
		(row["route"].(string) != "direct" && row["route"].(string) != "tunnel") ||
		row["state"].(string) != "published" {
		return nil, nil
	}
	r.mu.Lock()
	_, err = r.exec(`UPDATE onboarding SET checked_at = ?, last_seen = ?
		WHERE instance_id = ?`, now, now, instanceID)
	r.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return r.getRow(instanceID)
}

// PublicEntry ports Registry.public_entry: a nil map is None.
func (r *Registry) PublicEntry(instanceID string) (map[string]any, error) {
	if r.visibility != nil && !r.visibility(instanceID) {
		return nil, nil
	}
	if !r.enabled {
		return nil, nil
	}
	row, err := r.getRow(instanceID)
	if err != nil {
		return nil, err
	}
	if row == nil {
		return nil, nil
	}
	now := r.clock()
	checkedAt, ok := row["checked_at"].(int64)
	if row["state"].(string) != "published" || row["consent"].(int64) != 1 ||
		!ok || now-checkedAt < 0 || now-checkedAt > 60 ||
		now < row["last_seen"].(int64) {
		return nil, nil
	}
	snap, err := r.live(instanceID, row["owner_id"].(string), now)
	if err != nil {
		if errors.Is(err, errRegistryPermission) {
			return nil, nil
		}
		return nil, err
	}
	if snap.Revision != row["revision"].(int64) ||
		row["owner_id"] != snap.Binding.OwnerID ||
		row["order_id"] != snap.Binding.OrderID ||
		row["license_id"] != snap.Binding.LicenseID {
		return nil, nil
	}
	return map[string]any{
		"hostname":   row["hostname"],
		"checked_at": checkedAt,
		"generation": row["generation"],
	}, nil
}

// HealthView is the read-only onboarding state the node chain health
// pass (nodealerts.ChainPass) checks. Found is false without a row.
type HealthView struct {
	Found         bool
	Consent       bool
	Route         string
	Hostname      string
	State         string
	TunnelUnready int64
}

// HealthView reads instanceID's onboarding row without changing it.
func (r *Registry) HealthView(instanceID string) (HealthView, error) {
	row, err := r.getRow(instanceID)
	if err != nil || row == nil {
		return HealthView{}, err
	}
	v := HealthView{Found: true}
	v.Consent = row["consent"].(int64) == 1
	v.Route, _ = row["route"].(string)
	v.Hostname, _ = row["hostname"].(string)
	v.State, _ = row["state"].(string)
	r.mu.Lock()
	err = r.queryRow(`SELECT tunnel_unready_count FROM onboarding WHERE instance_id = ?`, instanceID).Scan(&v.TunnelUnready)
	r.mu.Unlock()
	if err != nil {
		return HealthView{}, err
	}
	return v, nil
}

// ProofCheck runs one HTTPS instance-proof check against the registered
// hostname with a fresh challenge, exactly as the publication does
// (verifier.Check + proofMatches), and changes nothing. false = no row
// or the proof failed.
func (r *Registry) ProofCheck(instanceID string, verifier ProofVerifierPort) (bool, error) {
	if verifier == nil {
		return false, nil
	}
	row, err := r.getRow(instanceID)
	if err != nil || row == nil {
		return false, err
	}
	challenge := tokenURLSafe(32)
	proof, err := verifier.Check(row, challenge)
	if err != nil {
		return false, nil
	}
	hostname, _ := row["hostname"].(string)
	return proofMatches(proof, instanceID, hostname, row["generation"].(int64), challenge), nil
}

// Close releases the registry's database handle.
func (r *Registry) Close() error {
	return r.db.Close()
}

// RegistryEntry is one registry row for the administrator node list.
type RegistryEntry struct {
	InstanceID, OwnerID, Hostname, State, Country string
	LastSeen                                      int64
}

// List returns every registry row (read-only; administrator node list).
func (r *Registry) List() ([]RegistryEntry, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	rows, err := r.db.Query(storage.Rebind(r.dialect, `SELECT instance_id,owner_id,hostname,state,last_seen,COALESCE(country,'') FROM onboarding ORDER BY last_seen DESC`))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []RegistryEntry
	for rows.Next() {
		var e RegistryEntry
		if err := rows.Scan(&e.InstanceID, &e.OwnerID, &e.Hostname, &e.State, &e.LastSeen, &e.Country); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}
