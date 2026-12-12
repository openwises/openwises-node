package nodeconfig

// removal_guard.go — the card 「删除节点」 (Kris 2026-12-05): an owner may
// remove a node only while nobody uses it. ActiveSeats counts what still
// blocks it: paid, manual and gift seats that are live or inside the
// payment grace window, plus gifts not yet accepted. Owner and test seats
// count too (the owner revokes them first).

import (
	"database/sql"
	"errors"
)

// ErrRemoveHasSeats: the node still has active seats.
var ErrRemoveHasSeats = errors.New("has_seats")

// removalGraceSeconds matches seatcheckout.GraceSeconds (3 days of
// service while the payment is retried).
const removalGraceSeconds = 3 * 86400

type removalQuerier interface {
	QueryRow(query string, args ...any) *sql.Row
}

func activeSeats(q removalQuerier, instanceID string, now int64) (int64, error) {
	var total int64
	for _, st := range []struct {
		q    string
		args []any
	}{
		{`SELECT count(*) FROM seat_subscriptions WHERE instance_id=? AND revoked_at=0 AND status IN ('active','past_due','trialing','incomplete') AND period_end>?`,
			[]any{instanceID, now - removalGraceSeconds}},
		{`SELECT count(*) FROM seat_gifts WHERE instance_id=? AND status='pending'`, []any{instanceID}},
	} {
		var n int64
		if err := q.QueryRow(st.q, st.args...).Scan(&n); err != nil {
			if missingTable(err) {
				continue
			}
			return 0, err
		}
		total += n
	}
	return total, nil
}

// ActiveSeats is the number of seats that block removing instanceID.
func (s *Service) ActiveSeats(instanceID string) (int64, error) {
	return activeSeats(s.DB, instanceID, s.now())
}

// EverSold reports whether instanceID ever had a seat (any state).
func (s *Service) EverSold(instanceID string) bool {
	var n int64
	if err := s.DB.QueryRow(`SELECT count(*) FROM seat_subscriptions WHERE instance_id=?`, instanceID).Scan(&n); err != nil {
		return false
	}
	return n > 0
}

// RemoveNodeIfUnused is the owner 「删除节点」: RemoveNode, refused with
// ErrRemoveHasSeats while ActiveSeats > 0 (checked again inside the
// removal transaction).
func (s *Service) RemoveNodeIfUnused(owner, instanceID string) error {
	return s.removeNode(owner, instanceID, true)
}
