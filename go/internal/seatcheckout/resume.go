package seatcheckout

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"openwises/platform/internal/bans"
)

// Resume auto-renewal (owner 2026-11-20): the buyer undoes their own
// 「取消自动续费」 while the paid period is still running. A cancel that has
// not reached Stripe yet is simply withdrawn; otherwise pending action
// "resume" sets cancel_at_period_end=false through ProcessActions.

// ErrNotResumable: the seat is not a running seat the buyer cancelled.
var ErrNotResumable = &Error{"not_resumable", "这个席位不能恢复续费（未取消续费、已到期，或是平台停止的续费）。", "This seat cannot resume auto-renew (renewal is on, the seat ended, or the platform stopped renewal)."}

// RenewalResumer is implemented by clients that can resume a subscription.
type RenewalResumer interface {
	ResumeSubscription(ctx context.Context, key, id string) error
}

// ResumeSubscription clears cancel_at_period_end on subscription id.
func (h HTTPClient) ResumeSubscription(ctx context.Context, key, id string) error {
	if !subIDRe.MatchString(id) {
		return errors.New("stripe: invalid subscription id")
	}
	status, kind, err := h.call(ctx, key, http.MethodPost, "/v1/subscriptions/"+id, url.Values{"cancel_at_period_end": {"false"}}, "")
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("stripe status %d %s", status, kind)
	}
	return nil
}

// ResumeRenewal resumes customer's own cancelled seat. It reports whether a
// Stripe call was queued (false: the cancel was withdrawn before it was sent).
func (s *Service) ResumeRenewal(customer, seat string) (bool, error) {
	queued := false
	err := s.Run(true, func(c *sql.Conn) error {
		ctx := context.Background()
		var buyer, instance string
		err := c.QueryRowContext(ctx, `SELECT buyer_ref,instance_id FROM seat_market WHERE seat_ref=? AND customer_id=?`, seat, customer).Scan(&buyer, &instance)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNoSeat
		}
		if err != nil {
			return err
		}
		if owner, _ := nodeOwner(ctx, c, instance); bans.SharerRestricted(ctx, c, owner) != nil {
			return ErrNotForSale
		}
		var status, reason, pending string
		var cape, periodEnd, revoked int64
		err = c.QueryRowContext(ctx, `SELECT status,cancel_at_period_end,cancel_reason,pending_action,period_end,revoked_at FROM seat_subscriptions WHERE seat_ref=? AND instance_id=? AND buyer_ref=?`,
			seat, instance, buyer).Scan(&status, &cape, &reason, &pending, &periodEnd, &revoked)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNoSeat
		}
		if err != nil {
			return err
		}
		now := s.Now()
		if (status != "active" && status != "past_due") || revoked != 0 || periodEnd <= now || reason != "buyer" {
			return ErrNotResumable
		}
		// An old-price seat never renews again (buyer-pays, 2026-11-21):
		// the buyer buys again at the new price instead.
		var model string
		if err := c.QueryRowContext(ctx, `SELECT pricing_model FROM seat_orders WHERE order_ref=?`, seat).Scan(&model); err != nil {
			return err
		}
		if model == "" {
			return ErrNotResumable
		}
		switch {
		case pending == "cancel_at_period_end" && cape == 0:
			_, err = c.ExecContext(ctx, `UPDATE seat_subscriptions SET pending_action='',cancel_reason='',action_attempts=0,action_error='',updated=? WHERE seat_ref=? AND pending_action='cancel_at_period_end'`, now, seat)
			return err
		case cape == 1 && (pending == "" || pending == "resume"):
			_, err = c.ExecContext(ctx, `UPDATE seat_subscriptions SET pending_action='resume',action_attempts=0,action_error='',updated=? WHERE seat_ref=?`, now, seat)
			queued = err == nil
			return err
		}
		return ErrNotResumable
	})
	return queued, err
}
