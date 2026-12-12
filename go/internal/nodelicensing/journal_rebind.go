package licensing

// journal_rebind.go — owner rebind (node 1.0.19, spec
// docs/node-owner-rebind-spec.md §5 step 4.2): the heartbeat state
// (sequence watermark, last receipt id, revision) moves from the old
// binding's row to the new binding's row, and the revision becomes the
// rebind's revision (last_binding_revision). The old receipt is kept with
// the row (it names the old binding, so it no longer verifies: the node is
// on its offline grace until the next heartbeat receipt).

import (
	"context"
	"database/sql"
	"errors"
)

// MoveBinding moves the state of from to to and sets its revision to
// revision (never lower). Idempotent: with no row for from (already moved,
// or never a heartbeat) it only raises the revision of an existing to row.
func (j *StateJournal) MoveBinding(from, to *Binding, revision int64) error {
	if !ValidBinding(from) || !ValidBinding(to) || from.InstanceID != to.InstanceID || revision < 0 {
		return errors.New("invalid binding move")
	}
	return j.withTx(true, func(tx txOps) error {
		ctx := context.Background()
		state, err := j.readState(tx, from)
		if err != nil {
			return err
		}
		if state == nil {
			cur, err := j.readState(tx, to)
			if err != nil || cur == nil || cur.Revision >= revision {
				return err
			}
			cur.Revision = revision
			return j.writeState(tx, to, cur, nil)
		}
		var receipt sql.NullString
		if err := tx.QueryRowContext(ctx, "SELECT receipt FROM licensing_state WHERE license_id=? AND instance_id=?",
			from.LicenseID, from.InstanceID).Scan(&receipt); err != nil {
			return err
		}
		moved := *state
		moved.LicenseID = to.LicenseID
		if moved.Revision < revision {
			moved.Revision = revision
		}
		r := receipt.String
		if from.LicenseID != to.LicenseID {
			if _, err := tx.ExecContext(ctx, "DELETE FROM licensing_state WHERE license_id=? AND instance_id=?", from.LicenseID, from.InstanceID); err != nil {
				return err
			}
		}
		return j.writeState(tx, to, &moved, &r)
	})
}

// LastRevision is the stored revision of binding (0 = no state).
func (j *StateJournal) LastRevision(binding *Binding) (int64, error) {
	st, err := j.Load(binding)
	if err != nil || st == nil {
		return 0, err
	}
	return st.Revision, nil
}
