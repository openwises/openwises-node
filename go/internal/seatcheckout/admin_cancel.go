package seatcheckout

import (
	"context"
	"database/sql"
	"errors"
)

// AdminCancelRenewal is the administrator's stop-auto-renewal for any seat
// subscription (issue #45). It queues the same cancel_at_period_end action
// as the buyer's own cancel; ProcessActions makes the Stripe call.
func (s *Service) AdminCancelRenewal(seat string) (bool, error) {
	queued := false
	err := s.Run(true, func(c *sql.Conn) error {
		ctx := context.Background()
		var buyer, instance string
		err := c.QueryRowContext(ctx, `SELECT buyer_ref,instance_id FROM seat_subscriptions WHERE seat_ref=?`, seat).Scan(&buyer, &instance)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNoSeat
		}
		if err != nil {
			return err
		}
		queued, err = requestCancel(ctx, sqlConnExec{c}, seat, instance, buyer, s.Now())
		return err
	})
	return queued, err
}
