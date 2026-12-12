package nodeconfig

// removal_schedule.go — 「到期后自动删除」 (c91): an owner whose node still
// has seats in use can ask for the node to be removed once the last seat
// ends. Sales pause at once (no new buyers; the health pass stops the
// renewals of plans no longer on sale) and ScheduledRemovalPass removes
// the node through RemoveNodeIfUnused when nothing blocks it any more.

import (
	"database/sql"
	"errors"
)

// RemovalScheduleSchema keeps the scheduled removals.
const RemovalScheduleSchema = `CREATE TABLE IF NOT EXISTS node_remove_after(instance_id TEXT PRIMARY KEY,owner_id TEXT NOT NULL,requested INTEGER NOT NULL)`

// SeatsInUse is what blocks removal: the count (ActiveSeats) and the
// latest end date of the running seats (0 when unknown).
func (s *Service) SeatsInUse(instanceID string) (int64, int64, error) {
	n, err := activeSeats(s.DB, instanceID, s.now())
	if err != nil || n == 0 {
		return n, 0, err
	}
	var last sql.NullInt64
	if err := s.DB.QueryRow(`SELECT MAX(period_end) FROM seat_subscriptions WHERE instance_id=? AND revoked_at=0 AND status IN ('active','past_due','trialing','incomplete')`,
		instanceID).Scan(&last); err != nil && !missingTable(err) {
		return n, 0, err
	}
	return n, last.Int64, nil
}

// ScheduleRemoval pauses the node's sales and records the removal.
func (s *Service) ScheduleRemoval(owner, instanceID string) error {
	var bound string
	if err := s.DB.QueryRow(`SELECT owner_id FROM license_authority_bindings WHERE instance_id=?`, instanceID).Scan(&bound); err != nil || bound != owner {
		return ErrRemoveNotOwner
	}
	if _, err := s.DB.Exec(RemovalScheduleSchema); err != nil {
		return err
	}
	if err := s.PauseSales(owner, instanceID); err != nil && !errors.Is(err, ErrNothingOnSale) {
		var e *Error
		if !errors.As(err, &e) {
			return err
		}
	}
	now := s.now()
	if _, err := s.DB.Exec(`INSERT INTO node_remove_after(instance_id,owner_id,requested) VALUES(?,?,?) ON CONFLICT(instance_id) DO NOTHING`, instanceID, owner, now); err != nil {
		return err
	}
	_, _ = s.DB.Exec(`INSERT INTO auth_audit VALUES(?,?,?)`, owner, "node.remove_scheduled:"+instanceID, now)
	return nil
}

// RemovalScheduled reports whether 「到期后自动删除」 is on for instanceID.
func (s *Service) RemovalScheduled(instanceID string) bool {
	var n int
	if err := s.DB.QueryRow(`SELECT count(*) FROM node_remove_after WHERE instance_id=?`, instanceID).Scan(&n); err != nil {
		return false
	}
	return n > 0
}

// ScheduledRemovalPass removes the scheduled nodes nothing blocks any
// more and returns how many it removed.
func (s *Service) ScheduledRemovalPass() (int, error) {
	rows, err := s.DB.Query(`SELECT instance_id,owner_id FROM node_remove_after ORDER BY requested LIMIT 50`)
	if err != nil {
		if missingTable(err) {
			return 0, nil
		}
		return 0, err
	}
	type row struct{ iid, owner string }
	var list []row
	for rows.Next() {
		var x row
		if err := rows.Scan(&x.iid, &x.owner); err != nil {
			rows.Close()
			return 0, err
		}
		list = append(list, x)
	}
	rows.Close()
	done := 0
	for _, x := range list {
		err := s.RemoveNodeIfUnused(x.owner, x.iid)
		switch {
		case errors.Is(err, ErrRemoveHasSeats):
			continue
		case err != nil && !errors.Is(err, ErrRemoveNotOwner):
			return done, err
		}
		if _, err := s.DB.Exec(`DELETE FROM node_remove_after WHERE instance_id=?`, x.iid); err != nil {
			return done, err
		}
		if err == nil {
			done++
		}
	}
	return done, nil
}
