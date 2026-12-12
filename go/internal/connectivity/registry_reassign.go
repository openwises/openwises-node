package connectivity

import (
	"database/sql"
	"errors"
	"fmt"
)

// Reassign moves instanceID's onboarding row from fromOwner's binding to
// the new owner's (admin node transfer, 2026-11-27). Enroll refuses a
// reassignment by design; this is the one explicit, audited path, called
// only by portal.Accounts.TransferNode inside its transaction. Hostname,
// route and publication state stay. No row (a node never onboarded) is
// not an error.
func (r *Registry) Reassign(instanceID, fromOwner, toOwner, orderID, licenseID string, revision int64) error {
	if instanceID == "" || fromOwner == "" || toOwner == "" || orderID == "" || licenseID == "" || revision < 0 {
		return fmt.Errorf("registry reassign: incomplete binding")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	var owner string
	if err := r.queryRow(`SELECT owner_id FROM onboarding WHERE instance_id = ?`, instanceID).Scan(&owner); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		return err
	}
	if owner != fromOwner && owner != toOwner {
		return fmt.Errorf("registry reassign: owner mismatch")
	}
	_, err := r.exec(`UPDATE onboarding SET owner_id = ?, order_id = ?, license_id = ?,
		revision = ? WHERE instance_id = ?`, toOwner, orderID, licenseID, revision, instanceID)
	return err
}
