package seatcheckout

import (
	"context"
	"database/sql"
	"errors"
)

// AdminEndNow is 「立即结束」 for one paid subscription seat (Kris
// 2026-12-05): the seat is revoked now exactly like a refund-revoke
// (revokeSeat: status revoked, cancel_now queued so ProcessActions cancels
// the Stripe subscription at once with no renewal, a revoke delivery to
// the node). Nothing is refunded; a refund stays the separate refund flow.
// owner != "" is the node owner's own list: only seats on owner's nodes
// that owner bought themselves. States: ended | already | not_found |
// not_paid. Audit "seat.end_now:<seat>:no_refund" by actor.
func (s *Service) AdminEndNow(ctx context.Context, seat, actor, owner string) (string, error) {
	if seat == "" || actor == "" {
		return "not_found", nil
	}
	state := ""
	err := s.Run(true, func(c *sql.Conn) error {
		var st, instance string
		var revoked int64
		err := c.QueryRowContext(ctx, `SELECT status,revoked_at,instance_id FROM seat_subscriptions WHERE seat_ref=?`, seat).Scan(&st, &revoked, &instance)
		if errors.Is(err, sql.ErrNoRows) {
			state = "not_found"
			return nil
		}
		if err != nil {
			return err
		}
		if isManual(ctx, c, seat) {
			state = "not_paid"
			return nil
		}
		if owner != "" {
			var n int
			if err := c.QueryRowContext(ctx, `SELECT count(*) FROM seat_market m JOIN instance_registrations r ON r.instance_id=m.instance_id
WHERE m.seat_ref=? AND m.customer_id=? AND r.owner_id=?`, seat, owner, owner).Scan(&n); err != nil || n == 0 {
				state = "not_found"
				return nil
			}
		}
		if st == "revoked" || st == "canceled" || revoked != 0 {
			state = "already"
			return nil
		}
		o, err := loadOrder(ctx, c, `order_ref=?`, seat)
		if err != nil {
			return err
		}
		if o == nil {
			state = "not_found"
			return nil
		}
		now := s.Now()
		if err := revokeSeat(ctx, c, o, now); err != nil {
			return err
		}
		if _, err := c.ExecContext(ctx, `INSERT INTO auth_audit(actor,action,at) VALUES(?,?,?)`, actor, "seat.end_now:"+seat+":no_refund", now); err != nil {
			return err
		}
		state = "ended"
		return nil
	})
	if err != nil {
		return "", err
	}
	if state == "ended" {
		if _, perr := s.ProcessActions(ctx); perr != nil {
			s.logf("seatcheckout: end now: pending Stripe actions: %v", perr)
		}
	}
	return state, nil
}
