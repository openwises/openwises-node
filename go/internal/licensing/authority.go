// authority.go is a behavior-equivalent Go port of
// platform/app/openwises_licensing/authority.py (55 lines).
//
// Explicit reference authority storage; no order approval or account
// creation. This port targets SQLite, matching the Python adapter's
// connection contract (the tests drive it with sqlite3 connections); a
// PostgreSQL authority adapter belongs to the center-side storage line.
//
// Port notes: Python's db is a context-manager factory yielding a
// connection. Open plays that role; callers in tests return a fresh
// *sql.DB per call (with busy_timeout set in the DSN), mirroring
// sqlite3.connect(timeout=...). Load/InstallApprovedInTx take a querier so
// they compose inside a caller-owned transaction exactly like the Python
// methods take a connection.
package licensing

import (
	"context"
	"database/sql"
	"errors"
)

// AuthoritySchema is authority.py's SCHEMA, unchanged.
const AuthoritySchema = `
CREATE TABLE IF NOT EXISTS license_authority_bindings(
 instance_id TEXT PRIMARY KEY, owner_id TEXT NOT NULL, order_id TEXT NOT NULL,
 license_id TEXT NOT NULL, revision INTEGER NOT NULL, entitlement_end INTEGER NOT NULL,
 status TEXT NOT NULL CHECK(status IN ('active','revoked','expired')));
`

// Authority stores approved license bindings (Python authority.Authority).
type Authority struct {
	// Open yields a database handle, like Python's db context manager.
	Open func() (*sql.DB, error)
	// AccountExists reports whether an owner account exists; bindings for
	// unknown owners are invisible and cannot be installed.
	AccountExists func(ownerID string) bool
}

// Initialize creates the bindings table (Python Authority.initialize).
func (a *Authority) Initialize() error {
	db, err := a.Open()
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	_, err = db.Exec(AuthoritySchema)
	return err
}

// Load ports Authority.load: the snapshot for an instance, or (nil, nil)
// when there is no binding or the binding's owner no longer exists.
func (a *Authority) Load(q rowQuerier, instanceID string) (*AuthoritySnapshot, error) {
	var snap AuthoritySnapshot
	err := q.QueryRowContext(context.Background(),
		"SELECT owner_id, order_id, license_id, instance_id, revision, entitlement_end, status FROM license_authority_bindings WHERE instance_id=?",
		instanceID).Scan(&snap.Binding.OwnerID, &snap.Binding.OrderID, &snap.Binding.LicenseID,
		&snap.Binding.InstanceID, &snap.Revision, &snap.EntitlementEnd, &snap.Status)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !a.AccountExists(snap.Binding.OwnerID) {
		return nil, nil
	}
	return &snap, nil
}

// InstallApproved ports Authority.install_approved: a standalone trusted
// call that preserves the serialized behavior (BEGIN IMMEDIATE, then the
// in-transaction install, then commit; rollback on error).
func (a *Authority) InstallApproved(snapshot *AuthoritySnapshot, expectedRevision *int64) error {
	db, err := a.Open()
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	ctx := context.Background()
	conn, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		return err
	}
	if err := a.install(conn, snapshot, expectedRevision); err != nil {
		_, _ = conn.ExecContext(ctx, "ROLLBACK")
		return err
	}
	if _, err := conn.ExecContext(ctx, "COMMIT"); err != nil {
		return err
	}
	return nil
}

// InstallApprovedInTx ports Authority.install_approved_in_transaction.
// Internal atomic composition only; the caller owns BEGIN IMMEDIATE/COMMIT
// (passing a *sql.Tx makes that a type-level requirement where Python
// checks c.in_transaction at runtime). The same adapter lock must cover
// capacity checks and binding insertion. This does not approve an order or
// authenticate a public request.
func (a *Authority) InstallApprovedInTx(tx *sql.Tx, snapshot *AuthoritySnapshot, expectedRevision *int64) error {
	return a.install(tx, snapshot, expectedRevision)
}

func (a *Authority) install(q txOps, snapshot *AuthoritySnapshot, expectedRevision *int64) error {
	if snapshot == nil || !ValidBinding(&snapshot.Binding) ||
		snapshot.Revision < 0 || snapshot.EntitlementEnd < 0 ||
		(snapshot.Status != "active" && snapshot.Status != "revoked" && snapshot.Status != "expired") ||
		!a.AccountExists(snapshot.Binding.OwnerID) {
		return errors.New("Verified existing owner and approved binding required")
	}
	b := snapshot.Binding
	ctx := context.Background()
	var oldRevision, oldEntitlement int64
	var oldOwner, oldOrder, oldLicense, oldStatus string
	err := q.QueryRowContext(ctx,
		"SELECT owner_id, order_id, license_id, revision, entitlement_end, status FROM license_authority_bindings WHERE instance_id=?",
		b.InstanceID).Scan(&oldOwner, &oldOrder, &oldLicense, &oldRevision, &oldEntitlement, &oldStatus)
	if errors.Is(err, sql.ErrNoRows) {
		if expectedRevision != nil {
			return errors.New("Revision conflict")
		}
		_, err = q.ExecContext(ctx,
			"INSERT INTO license_authority_bindings VALUES(?,?,?,?,?,?,?)",
			b.InstanceID, b.OwnerID, b.OrderID, b.LicenseID,
			snapshot.Revision, snapshot.EntitlementEnd, snapshot.Status)
		return err
	}
	if err != nil {
		return err
	}
	if expectedRevision == nil || *expectedRevision != oldRevision ||
		snapshot.Revision <= oldRevision ||
		oldOwner != b.OwnerID || oldOrder != b.OrderID || oldLicense != b.LicenseID {
		return errors.New("Revision conflict or reassignment denied")
	}
	_, err = q.ExecContext(ctx,
		"UPDATE license_authority_bindings SET revision=?,entitlement_end=?,status=? WHERE instance_id=?",
		snapshot.Revision, snapshot.EntitlementEnd, snapshot.Status, b.InstanceID)
	return err
}
