package seatcheckout

// oldmodel_cancel.go — owner order 2026-11-21: subscriptions bought at
// the old price (seat price only, before the buyer-pays model) are not
// migrated to the new price silently. They are set to NOT renew
// (cancel_at_period_end through the existing action queue,
// ProcessActions); the buyer keeps the seat until the paid period ends,
// gets one e-mail (LifecyclePass, NoticePricingChanged) and a plain
// note on /account and /account/subscriptions, and can buy again at the
// new price. Manual seats are not touched (they are free and never
// renew).
//
// This is a one-off operator step: CancelOldModel(ctx, false, …) only
// lists the affected seats (dry run); apply=true marks them. It is
// idempotent: a marked seat is not listed again.

import (
	"context"
	"database/sql"
	"strings"
)

// ReasonPricingChanged is the cancel_reason of an old-price seat whose
// renewal was stopped by the buyer-pays change.
const ReasonPricingChanged = "pricing_model_changed"

// NoticePricingChanged is the buyer mail about it (seat_notices.kind).
const NoticePricingChanged = "pricing_changed"

// OldModelSeat is one subscription on the old price model.
type OldModelSeat struct {
	SeatRef, SubscriptionID, InstanceID, Domain, Customer string
	Status, PendingAction, Reason, PlanName, Period       string
	Currency                                              string
	PriceMinor, PeriodEnd                                 int64
	CancelAtPeriodEnd                                     bool
	// Action is what apply does: "cancel_at_period_end" (a Stripe call is
	// queued) or "mark" (renewal is already off or being turned off; only
	// the reason is recorded so it can never be resumed at the old price).
	Action string
}

// oldModelWhere selects paid, still running, not yet marked old-price
// seats (o = seat_orders, s = seat_subscriptions).
const oldModelWhere = `o.pricing_model='' AND o.mode<>'` + ModeManual + `' AND s.status IN ('active','past_due','unpaid','incomplete','trialing','paused')
AND s.revoked_at=0 AND s.cancel_reason<>'` + ReasonPricingChanged + `'`

// OldModelSeats lists the seats CancelOldModel would change.
func (s *Service) OldModelSeats(ctx context.Context) ([]OldModelSeat, error) {
	var out []OldModelSeat
	err := s.Run(false, func(c *sql.Conn) error {
		var err error
		out, err = oldModelSeats(ctx, c)
		return err
	})
	return out, err
}

func oldModelSeats(ctx context.Context, c *sql.Conn) ([]OldModelSeat, error) {
	rows, err := c.QueryContext(ctx, `SELECT s.seat_ref,s.subscription_id,s.instance_id,COALESCE(m.customer_id,''),s.status,s.pending_action,s.cancel_reason,
o.plan_name,o.period,o.currency,o.price_minor,s.period_end,s.cancel_at_period_end
FROM seat_subscriptions s JOIN seat_orders o ON o.order_ref=s.seat_ref LEFT JOIN seat_market m ON m.seat_ref=s.seat_ref
WHERE `+oldModelWhere+` ORDER BY s.period_end,s.seat_ref`)
	if err != nil {
		return nil, err
	}
	var out []OldModelSeat
	for rows.Next() {
		var x OldModelSeat
		var cape int64
		if err := rows.Scan(&x.SeatRef, &x.SubscriptionID, &x.InstanceID, &x.Customer, &x.Status, &x.PendingAction, &x.Reason,
			&x.PlanName, &x.Period, &x.Currency, &x.PriceMinor, &x.PeriodEnd, &cape); err != nil {
			rows.Close()
			return nil, err
		}
		x.CancelAtPeriodEnd = cape == 1
		x.Action = "mark"
		if !x.CancelAtPeriodEnd && x.PendingAction == "" {
			x.Action = "cancel_at_period_end"
		}
		out = append(out, x)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range out {
		d, err := instanceDomain(ctx, c, out[i].InstanceID)
		if err != nil {
			return nil, err
		}
		out[i].Domain = d
	}
	return out, nil
}

// CancelOldModel lists (apply=false) or stops (apply=true) the renewal
// of every old-price seat. With apply, each seat gets
// cancel_reason=pricing_model_changed; a seat still renewing also gets
// pending_action=cancel_at_period_end, then the queue runs
// (ProcessActions) and Stripe stops the renewal. A seat with a pending
// "resume" is turned back into a cancel. Every change is audited with
// actor. It returns the seats as found before the change.
func (s *Service) CancelOldModel(ctx context.Context, apply bool, actor string) ([]OldModelSeat, error) {
	actor = strings.TrimSpace(actor)
	if apply && (actor == "" || len(actor) > 160) {
		return nil, &Error{"invalid_actor", "操作人无效。", "Invalid actor."}
	}
	if !apply {
		return s.OldModelSeats(ctx)
	}
	var seats []OldModelSeat
	queued := false
	err := s.Run(true, func(c *sql.Conn) error {
		var err error
		if seats, err = oldModelSeats(ctx, c); err != nil {
			return err
		}
		now := s.Now()
		for _, x := range seats {
			q := `UPDATE seat_subscriptions SET cancel_reason=?,updated=? WHERE seat_ref=? AND cancel_reason<>?`
			args := []any{ReasonPricingChanged, now, x.SeatRef, ReasonPricingChanged}
			switch {
			case x.Action == "cancel_at_period_end" || x.PendingAction == "resume":
				q = `UPDATE seat_subscriptions SET pending_action='cancel_at_period_end',cancel_reason=?,action_attempts=0,action_error='',updated=? WHERE seat_ref=? AND cancel_reason<>?`
				queued = true
			}
			if _, err := c.ExecContext(ctx, q, args...); err != nil {
				return err
			}
			if _, err := c.ExecContext(ctx, `INSERT INTO auth_audit VALUES(?,?,?)`, actor, "seat.renewal_stopped:"+ReasonPricingChanged+":"+x.SeatRef, now); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return seats, err
	}
	if queued {
		if _, err := s.ProcessActions(ctx); err != nil {
			s.logf("seatcheckout: old-price renewals: %v", err)
		}
	}
	return seats, nil
}
