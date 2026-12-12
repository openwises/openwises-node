package seatcheckout

// receipt.go — the buyer's receipt of one paid seat invoice (buyer-pays
// model, 2026-11-21): three separate lines (seat price, platform service
// fee at the seat's stored rate, payment processing fee), the total, no
// tax collected.
// Only the buyer who owns the seat (seat_market.customer_id) reads it.

import (
	"context"
	"database/sql"
	"errors"
	"regexp"

	"openwises/platform/internal/nodepath"
	"openwises/platform/internal/nodeplace"
	"openwises/platform/internal/payouts"
)

// ReceiptPath is the receipt page (customer plane).
const ReceiptPath = SubscriptionsPath + "/receipt"

var invoiceIDRe = regexp.MustCompile(`^(in_[A-Za-z0-9]{6,250}|cr_[0-9a-f]{32})$`)

// Receipt is one paid invoice of a buyer's seat.
type Receipt struct {
	InvoiceID, SeatRef, InstanceID, Domain, PlanName, Period, Currency, RefundStatus string
	PricingModel                                                                     string
	PaidAt, PeriodEnd                                                                int64
	SeatMinor, ServiceFeeMinor, ProcessingMinor, TotalMinor                          int64
	ServiceFeeBPS                                                                    int64 // the seat's stored rate
	// PayMethod (-15y): "" card, "crypto" (ProcessingMinor is then the
	// crypto channel fee at CryptoFeeBPS).
	PayMethod    string
	CryptoFeeBPS int64
	Refund       *SeatRefund // deducted refund, when one was made
	// NodeLabel names the node on the receipt (-18: "VN Hanoi #3",
	// never the host; "" without a number); NodePlace and NodeNo give the
	// same name in the page language (nodeplace.Label).
	NodeLabel string
	NodePlace nodeplace.Place
	NodeNo    int64
}

// SeatRefund is the refund made on an invoice (seat_refunds).
type SeatRefund struct {
	AmountMinor int64
	Currency    string
	Status      string
	At          int64
}

// ErrNoReceipt: unknown invoice or not the buyer's.
var ErrNoReceipt = &Error{"no_receipt", "找不到这张收据。", "Receipt not found."}

// Receipt reads customer's receipt of invoice.
func (s *Service) Receipt(customer, invoice string) (*Receipt, error) {
	if customer == "" || !invoiceIDRe.MatchString(invoice) {
		return nil, ErrNoReceipt
	}
	var r Receipt
	err := s.Run(false, func(c *sql.Conn) error {
		ctx := context.Background()
		var o Order
		var paid int64
		err := c.QueryRowContext(ctx, `SELECT i.invoice_id,i.seat_ref,i.amount_minor,i.currency,i.period_end,i.paid_at,i.refund_status,
o.instance_id,o.plan_name,o.period,o.currency,o.price_minor,o.pricing_model,o.service_fee_minor,o.processing_fee_minor,o.total_minor,o.service_fee_bps,o.pay_method,o.crypto_fee_bps
FROM seat_invoices i JOIN seat_market m ON m.seat_ref=i.seat_ref JOIN seat_orders o ON o.order_ref=i.seat_ref
WHERE i.invoice_id=? AND m.customer_id=?`, invoice, customer).Scan(&r.InvoiceID, &r.SeatRef, &paid, &r.Currency, &r.PeriodEnd, &r.PaidAt, &r.RefundStatus,
			&r.InstanceID, &r.PlanName, &r.Period, &o.Currency, &o.PriceMinor, &o.PricingModel, &o.ServiceFeeMinor, &o.ProcessingMinor, &o.TotalMinor, &r.ServiceFeeBPS, &r.PayMethod, &r.CryptoFeeBPS)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNoReceipt
		}
		if err != nil {
			return err
		}
		in := orderInput(&o, r.InvoiceID, r.Currency, paid, r.PaidAt)
		r.PricingModel, r.TotalMinor = in.Model, paid
		r.SeatMinor, r.ServiceFeeMinor, r.ProcessingMinor = in.SeatMinor, in.ServiceFeeMinor, in.ProcessingMinor
		if in.Model != payouts.ModelBuyerPays {
			r.PricingModel, r.SeatMinor = "", paid // old price: one line
		}
		var ref SeatRefund
		err = c.QueryRowContext(ctx, `SELECT amount_minor,currency,status,updated FROM seat_refunds WHERE invoice_id=?`, invoice).Scan(&ref.AmountMinor, &ref.Currency, &ref.Status, &ref.At)
		switch {
		case err == nil:
			r.Refund = &ref
		case !errors.Is(err, sql.ErrNoRows) && !missingTable(err):
			return err
		}
		r.Domain, err = instanceDomain(ctx, c, r.InstanceID)
		if ref, rerr := nodepath.ByInstance(ctx, nodepath.ReadOnly(c), r.InstanceID, s.Now()); rerr == nil {
			r.NodeLabel, r.NodePlace, r.NodeNo = NodeLabel(ref), RefPlace(ref), ref.No
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	if r.NodeLabel == "" {
		r.NodeLabel = s.MailNodeOf(context.Background(), r.InstanceID).Label
	}
	return &r, nil
}
