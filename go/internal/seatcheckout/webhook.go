package seatcheckout

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"openwises/platform/internal/instanceoffers"
	"openwises/platform/internal/payouts"
)

// Event is the part of a (signature-verified) Stripe event the seat
// routing reads. Fields cover checkout sessions, invoices (old and
// 2025+ API shapes), invoice payments, subscriptions, charges and
// disputes.
type Event struct {
	ID   string `json:"id"`
	Type string `json:"type"`
	Data struct {
		Object eventObject `json:"object"`
	} `json:"data"`
}

type eventObject struct {
	ID                string            `json:"id"`
	Mode              string            `json:"mode"`
	ClientReferenceID string            `json:"client_reference_id"`
	PaymentStatus     string            `json:"payment_status"`
	AmountTotal       int64             `json:"amount_total"`
	AmountPaid        int64             `json:"amount_paid"`
	Currency          string            `json:"currency"`
	Metadata          map[string]string `json:"metadata"`
	PaymentIntent     json.RawMessage   `json:"payment_intent"`
	Charge            json.RawMessage   `json:"charge"`
	Invoice           json.RawMessage   `json:"invoice"`
	Subscription      json.RawMessage   `json:"subscription"`
	Customer          json.RawMessage   `json:"customer"`
	HostedInvoiceURL  string            `json:"hosted_invoice_url"`
	Refunded          bool              `json:"refunded"`
	AmountRefunded    int64             `json:"amount_refunded"`
	Refunds           struct {
		Data []struct {
			ID     string `json:"id"`
			Amount int64  `json:"amount"`
		} `json:"data"`
	} `json:"refunds"`
	Status            string `json:"status"`
	BillingReason     string `json:"billing_reason"`
	CancelAtPeriodEnd bool   `json:"cancel_at_period_end"`
	CurrentPeriodEnd  int64  `json:"current_period_end"`
	Parent            struct {
		SubscriptionDetails struct {
			Subscription json.RawMessage   `json:"subscription"`
			Metadata     map[string]string `json:"metadata"`
		} `json:"subscription_details"`
	} `json:"parent"`
	SubscriptionDetails struct {
		Metadata map[string]string `json:"metadata"`
	} `json:"subscription_details"`
	Lines struct {
		Data []struct {
			Period struct {
				End int64 `json:"end"`
			} `json:"period"`
		} `json:"data"`
	} `json:"lines"`
	Items struct {
		Data []struct {
			CurrentPeriodEnd int64 `json:"current_period_end"`
		} `json:"data"`
	} `json:"items"`
	Payment struct {
		PaymentIntent json.RawMessage `json:"payment_intent"`
		Charge        json.RawMessage `json:"charge"`
	} `json:"payment"`
}

// EventTypes are the webhook events the seat flow needs (the endpoint
// must subscribe to all of them; the fee-tier flow uses
// checkout.session.completed, invoice.paid and the charge events too).
var EventTypes = []string{
	"checkout.session.completed",
	"checkout.session.async_payment_succeeded",
	"checkout.session.async_payment_failed",
	"checkout.session.expired",
	"invoice.paid",
	"invoice.payment_failed",
	"invoice_payment.paid",
	"customer.subscription.updated",
	"customer.subscription.deleted",
	"charge.refunded",
	"charge.dispute.created",
	"charge.dispute.closed",
}

// refID reads an id field sent as a string or an expanded object.
func refID(raw json.RawMessage) string {
	if len(raw) == 0 || string(raw) == "null" {
		return ""
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	var o struct {
		ID string `json:"id"`
	}
	if json.Unmarshal(raw, &o) == nil {
		return o.ID
	}
	return ""
}

// deriveRef is the deterministic delivery ref of a cause.
func deriveRef(kind, id string) string {
	sum := sha256.Sum256([]byte("openwises-seat:" + kind + ":" + id))
	return "sco_" + hex.EncodeToString(sum[:16])
}

func (o *eventObject) invoiceMeta() map[string]string {
	if md := o.Parent.SubscriptionDetails.Metadata; md[MetaKind] == KindSeat {
		return md
	}
	if md := o.SubscriptionDetails.Metadata; md[MetaKind] == KindSeat {
		return md
	}
	return nil
}

func (o *eventObject) invoiceSubscription() string {
	if id := refID(o.Parent.SubscriptionDetails.Subscription); id != "" {
		return id
	}
	return refID(o.Subscription)
}

func (o *eventObject) invoicePeriodEnd() int64 {
	var end int64
	for _, l := range o.Lines.Data {
		end = max(end, l.Period.End)
	}
	return end
}

func (o *eventObject) subscriptionPeriodEnd() int64 {
	end := o.CurrentPeriodEnd
	for _, it := range o.Items.Data {
		end = max(end, it.CurrentPeriodEnd)
	}
	return end
}

// seatBySubscription finds the seat of a Stripe subscription id.
func (s *Service) seatBySubscription(ctx context.Context, sub string) (string, error) {
	if sub == "" {
		return "", nil
	}
	var ref string
	err := s.Run(false, func(c *sql.Conn) error {
		err := c.QueryRowContext(ctx, `SELECT seat_ref FROM seat_subscriptions WHERE subscription_id=?`, sub).Scan(&ref)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		return err
	})
	return ref, err
}

// invoiceForCharge finds the seat invoice a charge/dispute belongs to.
func (s *Service) invoiceForCharge(ctx context.Context, o *eventObject) (inv, seat string, err error) {
	pi, charge, direct := refID(o.PaymentIntent), refID(o.Charge), refID(o.Invoice)
	if strings.HasPrefix(o.ID, "ch_") {
		charge = o.ID
	}
	err = s.Run(false, func(c *sql.Conn) error {
		try := func(q string, arg string) error {
			if arg == "" || inv != "" {
				return nil
			}
			err := c.QueryRowContext(ctx, q, arg).Scan(&inv, &seat)
			if errors.Is(err, sql.ErrNoRows) {
				inv, seat = "", ""
				return nil
			}
			return err
		}
		for _, step := range []struct{ q, arg string }{
			{`SELECT invoice_id,seat_ref FROM seat_invoices WHERE invoice_id=?`, direct},
			{`SELECT invoice_id,seat_ref FROM seat_invoices WHERE payment_intent=? AND payment_intent<>''`, pi},
			{`SELECT invoice_id,seat_ref FROM seat_invoices WHERE charge_id=? AND charge_id<>''`, charge},
			{`SELECT i.invoice_id,i.seat_ref FROM seat_invoice_payments p JOIN seat_invoices i ON i.invoice_id=p.invoice_id WHERE p.payment_intent=? AND p.payment_intent<>''`, pi},
			{`SELECT i.invoice_id,i.seat_ref FROM seat_invoice_payments p JOIN seat_invoices i ON i.invoice_id=p.invoice_id WHERE p.charge_id=? AND p.charge_id<>''`, charge},
		} {
			if err := try(step.q, step.arg); err != nil {
				return err
			}
		}
		return nil
	})
	return inv, seat, err
}

// ApplyEvent applies a verified Stripe event body when it belongs to a
// seat; handled=false leaves it to the fee-tier handler. Each event id
// is applied once (stripe_events); every write is also idempotent on
// its own key (invoice id, derived delivery refs), so a retried event
// after a partial failure is safe. An error means "retry" (5xx).
func (s *Service) ApplyEvent(body []byte) (handled bool, result string, err error) {
	var ev Event
	if json.Unmarshal(body, &ev) != nil || ev.ID == "" {
		return false, "", nil
	}
	obj := &ev.Data.Object
	ctx := context.Background()
	var seat, invoice string
	switch ev.Type {
	case "checkout.session.completed", "checkout.session.async_payment_succeeded",
		"checkout.session.async_payment_failed", "checkout.session.expired":
		if obj.Metadata[MetaKind] != KindSeat {
			return false, "", nil
		}
		seat = obj.ClientReferenceID
	case "invoice.paid", "invoice.payment_failed":
		if md := obj.invoiceMeta(); md != nil {
			seat = md[MetaOrderRef]
		} else if seat, err = s.seatBySubscription(ctx, obj.invoiceSubscription()); err != nil {
			return true, "", err
		}
		if seat == "" {
			return false, "", nil
		}
	case "invoice_payment.paid":
		if refID(obj.Invoice) == "" {
			return false, "", nil
		}
	case "customer.subscription.updated", "customer.subscription.deleted":
		if obj.Metadata[MetaKind] == KindSeat {
			seat = obj.Metadata[MetaOrderRef]
		} else if seat, err = s.seatBySubscription(ctx, obj.ID); err != nil {
			return true, "", err
		}
		if seat == "" {
			return false, "", nil
		}
	case "charge.refunded", "charge.dispute.created", "charge.dispute.closed":
		if invoice, seat, err = s.invoiceForCharge(ctx, obj); err != nil {
			return true, "", err
		}
		if invoice == "" {
			return false, "", nil
		}
	default:
		return false, "", nil
	}
	seen := 0
	if err := s.Run(false, func(c *sql.Conn) error {
		return c.QueryRowContext(ctx, `SELECT count(*) FROM stripe_events WHERE id=?`, ev.ID).Scan(&seen)
	}); err != nil {
		return true, "", err
	}
	if seen > 0 {
		return true, "duplicate", nil
	}
	var order *Order
	if seat != "" {
		if err := s.Run(false, func(c *sql.Conn) error {
			var err error
			order, err = loadOrder(ctx, c, `order_ref=?`, seat)
			if order != nil {
				order.PastOffers = pastOffers(ctx, c, seat)
			}
			return err
		}); err != nil {
			return true, "", err
		}
	}
	switch {
	case ev.Type == "invoice_payment.paid":
		result, err = s.invoicePayment(ctx, obj)
	case order == nil:
		result = "seat-unknown-order"
	case strings.HasPrefix(ev.Type, "checkout.session."):
		result, err = s.sessionEvent(ctx, ev, order)
	case ev.Type == "invoice.paid":
		result, err = s.invoicePaid(ctx, obj, order)
	case ev.Type == "invoice.payment_failed":
		result, err = s.invoiceFailed(ctx, obj, order)
	case strings.HasPrefix(ev.Type, "customer.subscription."):
		result, err = s.subscriptionEvent(ctx, ev, order)
	default:
		result, err = s.chargeEvent(ctx, ev, order, invoice)
	}
	if err != nil {
		return true, "", err
	}
	// Stripe calls queued by this event (cancel on refund / lost
	// dispute); a failure stays pending for the next pass.
	if _, perr := s.ProcessActions(ctx); perr != nil {
		s.logf("seatcheckout: pending Stripe actions: %v", perr)
	}
	uid, amount := "", int64(0)
	if order != nil {
		uid = order.OwnerUID
	}
	if ev.Type == "invoice.paid" {
		amount = obj.AmountPaid
	}
	err = s.Run(true, func(c *sql.Conn) error {
		_, err := c.ExecContext(ctx, `INSERT OR IGNORE INTO stripe_events(id,type,session,uid,amount,currency,result,received) VALUES(?,?,?,?,?,?,?,?)`,
			ev.ID, ev.Type, obj.ID, uid, amount, strings.ToLower(obj.Currency), result, s.Now())
		return err
	})
	if err != nil {
		return true, "", err
	}
	return true, result, nil
}

// metaMatches checks a seat metadata set against the stored order.
func metaMatches(md map[string]string, o *Order) bool {
	offer := md[MetaOffer] == strconv.FormatInt(o.OfferID, 10)
	for _, x := range o.PastOffers {
		offer = offer || md[MetaOffer] == strconv.FormatInt(x, 10)
	}
	return md[MetaOrderRef] == o.Ref && md[MetaInstance] == o.InstanceID && offer &&
		md[MetaOwner] == o.OwnerUID && md[MetaBuyer] == o.BuyerRef
}

// ensureSeat creates the seat_subscriptions row of order o if missing
// and links subscription sub (when given and not yet set).
func ensureSeat(ctx context.Context, c *sql.Conn, o *Order, sub string, now int64) error {
	if _, err := c.ExecContext(ctx, `INSERT OR IGNORE INTO seat_subscriptions(seat_ref,subscription_id,instance_id,owner_uid,buyer_ref,offer_id,
status,created,updated) VALUES(?,?,?,?,?,?,'incomplete',?,?)`, o.Ref, sub, o.InstanceID, o.OwnerUID, o.BuyerRef, o.OfferID, now, now); err != nil {
		return err
	}
	if sub != "" {
		_, err := c.ExecContext(ctx, `UPDATE seat_subscriptions SET subscription_id=?,updated=? WHERE seat_ref=? AND subscription_id=''`, sub, now, o.Ref)
		return err
	}
	return nil
}

func queueDelivery(ctx context.Context, c *sql.Conn, ref, seat, instance, kind, invoice string, periodEnd, now int64) error {
	// seq keeps the causal order (a grant before the revoke that
	// follows it in the same second); writers are serialised.
	_, err := c.ExecContext(ctx, `INSERT OR IGNORE INTO seat_deliveries(delivery_ref,seat_ref,instance_id,kind,invoice_id,period_end,created,seq)
VALUES(?,?,?,?,?,?,?,(SELECT COALESCE(MAX(seq),0)+1 FROM seat_deliveries))`, ref, seat, instance, kind, invoice, periodEnd, now)
	return err
}

// sessionEvent handles checkout.session.* of a known order.
func (s *Service) sessionEvent(ctx context.Context, ev Event, o *Order) (string, error) {
	obj := &ev.Data.Object
	if !metaMatches(obj.Metadata, o) || (o.SessionID != "" && o.SessionID != obj.ID) {
		s.logf("seatcheckout: event %s does not match order %s", ev.ID, o.Ref)
		return "seat-mismatch", nil
	}
	now := s.Now()
	sub := refID(obj.Subscription)
	switch ev.Type {
	case "checkout.session.completed", "checkout.session.async_payment_succeeded":
		// The subscription exists; invoice.paid grants and records.
		return "seat-subscribed", s.Run(true, func(c *sql.Conn) error {
			if err := ensureSeat(ctx, c, o, sub, now); err != nil {
				return err
			}
			_, err := c.ExecContext(ctx, `UPDATE seat_orders SET status=CASE WHEN status='paid' THEN 'paid' ELSE 'subscribed' END,session_id=?,updated=? WHERE order_ref=?`,
				obj.ID, now, o.Ref)
			return err
		})
	case "checkout.session.async_payment_failed":
		return "seat-failed", s.Run(true, func(c *sql.Conn) error {
			_, err := c.ExecContext(ctx, `UPDATE seat_orders SET status='failed',updated=? WHERE order_ref=? AND status<>'paid'`, now, o.Ref)
			return err
		})
	default: // expired
		return "seat-expired", s.Run(true, func(c *sql.Conn) error {
			_, err := c.ExecContext(ctx, `UPDATE seat_orders SET status='expired',updated=? WHERE order_ref=? AND status IN ('creating','open','uncertain')`, now, o.Ref)
			return err
		})
	}
}

// invoicePayment stores an invoice -> payment link (2025+ API).
func (s *Service) invoicePayment(ctx context.Context, obj *eventObject) (string, error) {
	inv, pi, ch := refID(obj.Invoice), refID(obj.Payment.PaymentIntent), refID(obj.Payment.Charge)
	return "invoice-payment-linked", s.Run(true, func(c *sql.Conn) error {
		if _, err := c.ExecContext(ctx, `INSERT OR IGNORE INTO seat_invoice_payments(invoice_id,payment_intent,charge_id,created) VALUES(?,?,?,?)`,
			inv, pi, ch, s.Now()); err != nil {
			return err
		}
		_, err := c.ExecContext(ctx, `UPDATE seat_invoices SET payment_intent=CASE WHEN payment_intent='' THEN ? ELSE payment_intent END,
charge_id=CASE WHEN charge_id='' THEN ? ELSE charge_id END WHERE invoice_id=?`, pi, ch, inv)
		return err
	})
}

func (s *Service) seatStatus(ctx context.Context, seat string) (status string, err error) {
	err = s.Run(false, func(c *sql.Conn) error {
		err := c.QueryRowContext(ctx, `SELECT status FROM seat_subscriptions WHERE seat_ref=?`, seat).Scan(&status)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		return err
	})
	return status, err
}

// invoicePaid: one payout order and one grant per paid invoice (first
// and every renewal).
func (s *Service) invoicePaid(ctx context.Context, obj *eventObject, o *Order) (string, error) {
	if md := obj.invoiceMeta(); md != nil && !metaMatches(md, o) {
		s.logf("seatcheckout: invoice %s metadata does not match order %s", obj.ID, o.Ref)
		return "seat-mismatch", nil
	}
	cur := strings.ToLower(strings.TrimSpace(obj.Currency))
	if !strings.HasPrefix(obj.ID, "in_") || len(cur) != 3 || obj.AmountPaid < 0 {
		return "seat-bad-invoice", nil
	}
	status, err := s.seatStatus(ctx, o.Ref)
	if err != nil {
		return "", err
	}
	if status == "revoked" {
		// Paid after a revocation: no seat; an administrator refunds.
		s.logf("seatcheckout: invoice %s paid on revoked seat %s (refund by an administrator)", obj.ID, o.Ref)
		return "seat-revoked-invoice", nil
	}
	now := s.Now()
	end := obj.invoicePeriodEnd()
	if end <= now {
		end = now + instanceoffers.PeriodDays(o.Period)*86400
	}
	// centre 93: an upgrade invoice applies its change (if the Stripe
	// response did not already) and books the difference; a renewal
	// applies a downgrade scheduled for it before it is booked.
	changeID := ""
	if obj.BillingReason == "subscription_update" || obj.BillingReason == "subscription_cycle" {
		reload := false
		if err := s.Run(true, func(c *sql.Conn) error {
			if obj.BillingReason == "subscription_cycle" {
				var err error
				reload, err = dueScheduled(ctx, c, o.Ref, now)
				return err
			}
			var err error
			if changeID, err = changeForInvoice(ctx, c, o.Ref, obj.ID); err != nil || changeID == "" {
				return err
			}
			if _, err := c.ExecContext(ctx, `UPDATE seat_plan_changes SET invoice_id=?,updated=? WHERE change_id=? AND invoice_id=''`, obj.ID, now, changeID); err != nil {
				return err
			}
			reload = true
			return applyChange(ctx, c, changeID, now)
		}); err != nil {
			return "", err
		}
		if reload {
			past := o.PastOffers
			if err := s.Run(false, func(c *sql.Conn) error {
				var err error
				o, err = loadOrder(ctx, c, `order_ref=?`, o.Ref)
				if o != nil {
					o.PastOffers = append(past, pastOffers(ctx, c, o.Ref)...)
				}
				return err
			}); err != nil || o == nil {
				return "", fmt.Errorf("seatcheckout: reload order after plan change: %v", err)
			}
		}
	}
	in := orderInput(o, obj.ID, cur, obj.AmountPaid, now)
	if changeID != "" {
		_ = s.Run(false, func(c *sql.Conn) error {
			if x, ok := changeInput(ctx, c, o, changeID, obj.ID, cur, obj.AmountPaid, now); ok {
				in = x
			}
			return nil
		})
	}
	in.SharerUID = s.payoutOwner(ctx, o, now) // node transfer: owner at payment time
	if obj.AmountPaid > 0 || obj.BillingReason != "subscription_update" {
		if _, err := s.Record(in); err != nil {
			return "", err
		}
	}
	pi, ch := refID(obj.PaymentIntent), refID(obj.Charge)
	result := "seat-renewed"
	if changeID != "" {
		result = "seat-plan-changed"
	}
	if obj.BillingReason == "subscription_create" {
		result = "seat-paid"
	}
	return result, s.Run(true, func(c *sql.Conn) error {
		if err := ensureSeat(ctx, c, o, obj.invoiceSubscription(), now); err != nil {
			return err
		}
		if _, err := c.ExecContext(ctx, `INSERT OR IGNORE INTO seat_invoices(invoice_id,seat_ref,payment_intent,charge_id,amount_minor,currency,period_end,paid_at,created)
SELECT ?,?,COALESCE(NULLIF(?,''),(SELECT payment_intent FROM seat_invoice_payments WHERE invoice_id=?),''),
COALESCE(NULLIF(?,''),(SELECT charge_id FROM seat_invoice_payments WHERE invoice_id=?),''),?,?,?,?,?`,
			obj.ID, o.Ref, pi, obj.ID, ch, obj.ID, obj.AmountPaid, cur, end, now, now); err != nil {
			return err
		}
		// A paid invoice ends a running grace period; an 'unpaid'
		// subscription (Stripe gave up retrying) paid within the 30-day
		// retention is active again (the grant restores the node user).
		if err := endGrace(ctx, c, o.Ref, now); err != nil {
			return err
		}
		if err := recordCustomer(ctx, c, o.Ref, refID(obj.Customer), now); err != nil {
			return err
		}
		if _, err := c.ExecContext(ctx, `UPDATE seat_subscriptions SET status=CASE WHEN status IN ('incomplete','past_due','unpaid') THEN 'active' ELSE status END,
period_end=CASE WHEN period_end<? THEN ? ELSE period_end END,updated=? WHERE seat_ref=?`, end, end, now, o.Ref); err != nil {
			return err
		}
		if _, err := c.ExecContext(ctx, `UPDATE seat_orders SET status='paid',paid_minor=CASE WHEN paid_at=0 THEN ? ELSE paid_minor END,
paid_currency=CASE WHEN paid_at=0 THEN ? ELSE paid_currency END,paid_at=CASE WHEN paid_at=0 THEN ? ELSE paid_at END,updated=? WHERE order_ref=?`,
			obj.AmountPaid, cur, now, now, o.Ref); err != nil {
			return err
		}
		return queueDelivery(ctx, c, deriveRef("grant", obj.ID), o.Ref, o.InstanceID, KindGrant, obj.ID, end, now)
	})
}

// invoiceFailed marks the seat past due. A failed renewal of a seat
// that was paid before starts the grace period (lifecycle.go): the
// grace delivery keeps the node user working until the grace end and
// the worker mails the buyer. No paid-period extension.
func (s *Service) invoiceFailed(ctx context.Context, obj *eventObject, o *Order) (string, error) {
	if obj.BillingReason == "subscription_update" {
		// centre 93: an upgrade waiting for the buyer (3DS). Stripe keeps
		// the subscription unchanged (pending_if_incomplete); the seat
		// stays as it is and the page shows the invoice link.
		return "seat-change-payment-pending", nil
	}
	result := "seat-past-due"
	err := s.Run(true, func(c *sql.Conn) error {
		now := s.Now()
		if _, err := c.ExecContext(ctx, `UPDATE seat_subscriptions SET status='past_due',updated=? WHERE seat_ref=? AND status IN ('active','incomplete')`, now, o.Ref); err != nil {
			return err
		}
		if obj.BillingReason == "subscription_create" {
			return nil
		}
		if err := recordCustomer(ctx, c, o.Ref, refID(obj.Customer), now); err != nil {
			return err
		}
		started, err := startGrace(ctx, c, o, obj.ID, obj.HostedInvoiceURL, now)
		if started {
			result = "seat-grace-started"
		}
		return err
	})
	return result, err
}

// subscriptionEvent tracks status and cancel_at_period_end; a stopped
// renewal or a deleted subscription is delivered as cancel_renewal
// (the seat ends at the paid period end).
func (s *Service) subscriptionEvent(ctx context.Context, ev Event, o *Order) (string, error) {
	obj := &ev.Data.Object
	if obj.Metadata[MetaKind] == KindSeat && !metaMatches(obj.Metadata, o) {
		return "seat-mismatch", nil
	}
	now := s.Now()
	deleted := ev.Type == "customer.subscription.deleted"
	status := obj.Status
	switch status {
	case "active", "past_due", "canceled", "incomplete", "incomplete_expired", "unpaid", "trialing", "paused":
	default:
		status = "active"
	}
	if deleted {
		status = "canceled"
	}
	stopped := deleted || obj.CancelAtPeriodEnd
	end := obj.subscriptionPeriodEnd()
	result := "seat-subscription-" + status
	if stopped {
		result = "seat-renewal-stopped"
	}
	return result, s.Run(true, func(c *sql.Conn) error {
		if err := ensureSeat(ctx, c, o, obj.ID, now); err != nil {
			return err
		}
		if err := recordCustomer(ctx, c, o.Ref, refID(obj.Customer), now); err != nil {
			return err
		}
		var cur string
		var cancel int64
		var action string
		if err := c.QueryRowContext(ctx, `SELECT status,cancel_at_period_end,pending_action FROM seat_subscriptions WHERE seat_ref=?`, o.Ref).Scan(&cur, &cancel, &action); err != nil {
			return err
		}
		if cur == "revoked" {
			return nil
		}
		flag := int64(0)
		if stopped {
			flag = 1
		}
		if action == "cancel_at_period_end" && stopped {
			action = ""
		}
		if _, err := c.ExecContext(ctx, `UPDATE seat_subscriptions SET status=?,cancel_at_period_end=?,pending_action=?,
period_end=CASE WHEN ?>period_end THEN ? ELSE period_end END,updated=? WHERE seat_ref=?`, status, flag, action, end, end, now, o.Ref); err != nil {
			return err
		}
		if stopped && cancel == 0 {
			// One cancel_renewal per stop (a later resume and stop again
			// is a new cause).
			return queueDelivery(ctx, c, deriveRef("cancel", ev.ID), o.Ref, o.InstanceID, KindCancelRenewal, "", end, now)
		}
		return nil
	})
}

// orderInput is the ledger entry of one paid invoice. A buyer-pays seat
// carries its three lines; an invoice that paid less than the stored
// total (a discount or proration) fills the seat price first, then the
// service fee, then processing. An old-model seat records no lines: the
// ledger gives the sharer the whole payment (no fees since 2026-11-21).
func orderInput(o *Order, invoice, cur string, paid, now int64) payouts.OrderInput {
	in := payouts.OrderInput{OrderID: invoice, BuyerRef: o.BuyerRef, SharerUID: o.OwnerUID, InstanceID: o.InstanceID,
		Plan: planLabel(o), Currency: cur, GrossMinor: paid, PaidAt: now}
	if o.PricingModel != payouts.ModelBuyerPays || !strings.EqualFold(cur, o.Currency) {
		return in
	}
	in.Model = payouts.ModelBuyerPays
	in.ServiceFeeBPS = o.ServiceFeeBPS
	in.SeatMinor = min(o.PriceMinor, paid)
	in.ServiceFeeMinor = min(o.ServiceFeeMinor, paid-in.SeatMinor)
	in.ProcessingMinor = paid - in.SeatMinor - in.ServiceFeeMinor
	return in
}

// planLabel is the ledger "plan" text.
func planLabel(o *Order) string {
	return truncateRunes(o.PlanName+" · "+strconv.FormatInt(o.Seats, 10)+" seat · "+o.Period, 200)
}

// chargeEvent handles refunds and disputes of a seat invoice. A full
// refund or a lost dispute revokes the seat and cancels the Stripe
// subscription; a partial refund is left for an administrator.
func (s *Service) chargeEvent(ctx context.Context, ev Event, o *Order, invoice string) (string, error) {
	obj := &ev.Data.Object
	kind, revoke := "", false
	switch ev.Type {
	case "charge.refunded":
		// Our deducted refund (refund.go): already a full cancellation,
		// never the manual partial-refund path.
		if ok, err := s.deductedRefundEvent(ctx, invoice, obj); err != nil || ok {
			return "seat-deducted-refund", err
		}
		if !obj.Refunded {
			// Held in the payout ledger until an administrator enters
			// the refunded amount (/admin/payouts, partial refunds).
			s.logf("seatcheckout: partial refund on %s (%s) left for an administrator", o.Ref, invoice)
			if _, err := s.SetRefund(invoice, payouts.RefundPartial, false); err != nil {
				var pe *payouts.Error
				if !errors.As(err, &pe) {
					return "", err
				}
			}
			return "seat-partial-refund", nil
		}
		kind, revoke = payouts.RefundRefunded, true
	case "charge.dispute.created":
		kind = payouts.RefundDisputed
	case "charge.dispute.closed":
		switch obj.Status {
		case "lost":
			kind, revoke = payouts.RefundLost, true
		case "won", "warning_closed":
			kind = "dispute_won"
		default:
			return "seat-dispute-" + obj.Status, nil
		}
	}
	status, err := s.SetRefund(invoice, kind, false)
	if err != nil {
		var pe *payouts.Error
		if !errors.As(err, &pe) {
			return "", err
		}
		status = "unrecorded"
	}
	refund := kind
	if kind == "dispute_won" {
		refund = ""
	}
	now := s.Now()
	err = s.Run(true, func(c *sql.Conn) error {
		if _, err := c.ExecContext(ctx, `UPDATE seat_invoices SET refund_status=? WHERE invoice_id=?`, refund, invoice); err != nil {
			return err
		}
		if _, err := c.ExecContext(ctx, `UPDATE seat_orders SET refund_status=?,updated=? WHERE order_ref=?`, refund, now, o.Ref); err != nil {
			return err
		}
		if !revoke {
			return nil
		}
		return revokeSeat(ctx, c, o, now)
	})
	if err != nil {
		return "", err
	}
	if revoke {
		return "seat-" + kind + ":" + status + ":revoked", nil
	}
	return "seat-" + kind + ":" + status, nil
}

// revokeSeat ends the seat now: status revoked, a revoke delivery, and
// the Stripe subscription queued for immediate cancellation.
func revokeSeat(ctx context.Context, c *sql.Conn, o *Order, now int64) error {
	if err := ensureSeat(ctx, c, o, "", now); err != nil {
		return err
	}
	if _, err := c.ExecContext(ctx, `UPDATE seat_subscriptions SET status='revoked',revoked_at=CASE WHEN revoked_at=0 THEN ? ELSE revoked_at END,
pending_action=CASE WHEN status IN ('revoked','canceled') AND pending_action='' THEN '' ELSE 'cancel_now' END,cancel_reason=CASE WHEN cancel_reason='' THEN 'revoked' ELSE cancel_reason END,
action_attempts=0,updated=? WHERE seat_ref=?`, now, now, o.Ref); err != nil {
		return err
	}
	return queueDelivery(ctx, c, deriveRef("revoke", o.Ref), o.Ref, o.InstanceID, KindRevoke, "", 0, now)
}
