package seatcheckout

import (
	"context"
	"database/sql"
	"errors"

	"openwises/platform/internal/instanceoffers"
	"openwises/platform/internal/nodeconfig"
)

// ErrPaidMove refuses a paid-seat move (no live paid seat, or the target
// plan is missing / full).
var ErrPaidMove = &Error{"paid_move", "这个付费席位不能移动：席位已结束，或目标节点没有这个套餐 / 已满。", "This paid seat cannot be moved: it has ended, or the target node lacks the plan or is full."}

// MovePaidSeat (c92a, same buyer, other node) re-issues a live paid seat
// on instance/offer: a new seat ref with the same Stripe subscription,
// period end, price and fee lines, then the old seat is revoked on its
// node WITHOUT any Stripe call (the subscription now belongs to the new
// seat). Invoices, refunds and payouts of past periods stay on the old
// ref; later renewals land on the new one (webhooks look the seat up by
// subscription id). Audited seat.move:<old>. Returns the new ref.
func (s *Service) MovePaidSeat(seat, instance string, offerID int64, actor string) (string, error) {
	instance = s.resolve(instance)
	ref := newRef()
	err := s.Run(true, func(c *sql.Conn) error {
		ctx, now := context.Background(), s.Now()
		o, err := loadOrder(ctx, c, `order_ref=?`, seat)
		if err != nil || o == nil {
			return ErrPaidMove
		}
		var sub, status, customer string
		var end, revoked int64
		if err := c.QueryRowContext(ctx, `SELECT s.subscription_id,s.status,s.period_end,s.revoked_at,m.customer_id FROM seat_subscriptions s JOIN seat_market m ON m.seat_ref=s.seat_ref WHERE s.seat_ref=?`, seat).
			Scan(&sub, &status, &end, &revoked, &customer); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrPaidMove
			}
			return err
		}
		if sub == "" || revoked > 0 || end <= now || o.Status != StatusPaid || status == "revoked" || status == "canceled" || instance == o.InstanceID {
			return ErrPaidMove
		}
		if err := checkNode(ctx, c, instance, "", now); err != nil {
			return ErrPaidMove
		}
		if _, err := c.ExecContext(ctx, `UPDATE instance_public_offers SET reported_at=reported_at WHERE instance_id=?`, instance); err != nil {
			return err
		}
		owner, offers, err := snapshotOffers(ctx, c, instance)
		if err != nil {
			return err
		}
		var offer *instanceoffers.Offer
		for i := range offers {
			if offers[i].ID == offerID {
				offer = &offers[i]
			}
		}
		bound, err := nodeOwner(ctx, c, instance)
		if err != nil {
			return err
		}
		if offer == nil || owner == "" || owner != bound {
			return ErrPaidMove
		}
		av, err := nodeconfig.OfferAvailability(ctx, c, instance, nodeconfig.Offer{PlanID: offer.PlanID, Name: offer.Name, Category: offer.AICategory, Seats: offer.Seats}, now)
		if err != nil {
			return err
		}
		if av.SoldOut(max(offer.Seats, 1)) {
			return ErrPaidMove
		}
		buyer, err := marketBuyerRef(ctx, c, customer, instance, now)
		if err != nil {
			return err
		}
		// Copy the order: same price, fees, payment facts; the target plan.
		if _, err := c.ExecContext(ctx, `INSERT INTO seat_orders(order_ref,instance_id,offer_id,plan_id,plan_name,seats,period,owner_uid,buyer_ref,price_minor,currency,mode,status,
session_id,checkout_url,payment_intent,paid_minor,paid_currency,paid_at,refund_status,created,updated,pricing_model,service_fee_minor,processing_fee_minor,total_minor,service_fee_bps,pay_method,crypto_fee_bps)
SELECT ?,?,?,?,?,?,period,?,?,price_minor,currency,mode,status,'','','',paid_minor,paid_currency,paid_at,'',?,?,pricing_model,service_fee_minor,processing_fee_minor,total_minor,service_fee_bps,pay_method,crypto_fee_bps
FROM seat_orders WHERE order_ref=?`, ref, instance, offer.ID, offer.PlanID, offer.Name, max(offer.Seats, 1), owner, buyer, now, now, seat); err != nil {
			return err
		}
		// Hand the subscription over first (subscription ids are looked up
		// by value), then revoke the old seat with no Stripe action.
		if _, err := c.ExecContext(ctx, `UPDATE seat_subscriptions SET subscription_id='',status='revoked',revoked_at=?,pending_action='',cancel_reason='moved',updated=? WHERE seat_ref=?`, now, now, seat); err != nil {
			return err
		}
		if _, err := c.ExecContext(ctx, `INSERT INTO seat_subscriptions(seat_ref,subscription_id,instance_id,owner_uid,buyer_ref,offer_id,status,period_end,cancel_at_period_end,cancel_reason,created,updated)
SELECT ?,?,?,?,?,?,?,period_end,cancel_at_period_end,CASE WHEN cancel_reason='moved' THEN '' ELSE cancel_reason END,?,? FROM seat_subscriptions WHERE seat_ref=?`,
			ref, sub, instance, owner, buyer, offer.ID, status, now, now, seat); err != nil {
			return err
		}
		if err := insertMarketSeat(ctx, c, ref, customer, instance, buyer, now); err != nil {
			return err
		}
		var stripeCustomer string
		if c.QueryRowContext(ctx, `SELECT customer FROM seat_lifecycle WHERE seat_ref=?`, seat).Scan(&stripeCustomer) == nil {
			if err := recordCustomer(ctx, c, ref, stripeCustomer, now); err != nil {
				return err
			}
		}
		if err := queueDelivery(ctx, c, deriveRef("revoke", seat), seat, o.InstanceID, KindRevoke, "", 0, now); err != nil {
			return err
		}
		if err := queueDelivery(ctx, c, deriveRef("move-grant", ref), ref, instance, KindGrant, "", end, now); err != nil {
			return err
		}
		_, err = c.ExecContext(ctx, `INSERT INTO auth_audit(actor,action,at) VALUES(?,?,?)`, actor+": to "+ref+" on "+instance, "seat.move:"+seat, now)
		return err
	})
	if err != nil {
		return "", err
	}
	return ref, nil
}
