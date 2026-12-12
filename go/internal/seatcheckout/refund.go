package seatcheckout

// refund.go — the deducted refund (owner rule 2026-11-11): an
// administrator refunds a seat order "after deducting fees". The buyer
// gets gross − Stripe fee − platform commission back
// (payouts.QuoteRefund), the platform keeps its commission, and the
// order counts as a FULL cancellation: the seat is revoked on the node,
// the Stripe subscription is cancelled at once (cancel_now action) and
// the sharer's payout for the order becomes 0 (an order already paid
// out leaves its net owed by the sharer, offset against later payouts).
//
// One refund per invoice (seat_refunds). The Stripe call is
// POST /v1/refunds {payment_intent, amount, metadata} with the
// Idempotency-Key "openwises-deducted-refund-<invoice>", so a retry
// after a lost answer never refunds twice. The key needs the
// "Charges and Refunds: Write" permission (owner action); without it the
// call fails with a permission error and nothing is cancelled.
//
// The charge.refunded webhook that follows is recognised as this flow
// (the charge's amount_refunded equals our amount; the refund id is
// taken from the charge's refunds when ours was not answered) and never enters the "partial refund — manual" path; it
// also completes a refund whose Stripe answer was lost (uncertain).

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"openwises/platform/internal/payouts"
)

// RefundSchema is the deducted refund table (appended to Schema).
var RefundSchema = []string{
	`CREATE TABLE IF NOT EXISTS seat_refunds(invoice_id TEXT PRIMARY KEY,seat_ref TEXT NOT NULL,payment_intent TEXT NOT NULL,
    amount_minor INTEGER NOT NULL,currency TEXT NOT NULL,refund_id TEXT NOT NULL DEFAULT '',status TEXT NOT NULL,
    error TEXT NOT NULL DEFAULT '',actor TEXT NOT NULL,created INTEGER NOT NULL,updated INTEGER NOT NULL,kind TEXT NOT NULL DEFAULT '')`,
}

func init() { Schema = append(Schema, RefundSchema...) }

// Refund kinds (seat_refunds.kind, -15f).
const (
	RefundByAdmin  = ""       // the administrator's deducted refund
	RefundBySharer = "sharer" // a refund the sharer agreed to (SharerRefund)
)

// refundColumns were added to seat_refunds by -15f (Migrate).
var refundColumns = []string{"kind TEXT NOT NULL DEFAULT ''"}

// Deducted refund statuses (seat_refunds.status).
const (
	RefundCreating  = "creating"  // row stored, Stripe not answered yet
	RefundUncertain = "uncertain" // the answer was lost; retry (same idempotency key) or wait for the webhook
	RefundSucceeded = "succeeded" // Stripe accepted; seat cancelled
	RefundFailed    = "failed"    // Stripe refused; nothing cancelled
)

// RefundParams is one POST /v1/refunds.
type RefundParams struct {
	PaymentIntent  string
	Amount         int64
	IdempotencyKey string
	Metadata       [][2]string
}

// Refunder creates refunds (HTTPClient implements it; test fakes may).
type Refunder interface {
	CreateRefund(ctx context.Context, key string, p RefundParams) (refundID string, err error)
}

// ErrRefundUncertain marks a refund call whose outcome is unknown.
var ErrRefundUncertain = errors.New("stripe refund outcome unknown")

// CreateRefund posts /v1/refunds. A transport error or 5xx/429 is
// ErrRefundUncertain (retry with the same idempotency key).
func (h HTTPClient) CreateRefund(ctx context.Context, key string, p RefundParams) (string, error) {
	if !strings.HasPrefix(p.PaymentIntent, "pi_") || p.Amount <= 0 || p.IdempotencyKey == "" {
		return "", errors.New("stripe: invalid refund request")
	}
	form := url.Values{"payment_intent": {p.PaymentIntent}, "amount": {strconv.FormatInt(p.Amount, 10)}, "reason": {"requested_by_customer"}}
	for _, kv := range p.Metadata {
		form.Set("metadata["+kv[0]+"]", kv[1])
	}
	status, kind, body, err := h.callBody(ctx, key, http.MethodPost, "/v1/refunds", form, p.IdempotencyKey)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrRefundUncertain, err)
	}
	if status == http.StatusTooManyRequests || status >= 500 {
		return "", fmt.Errorf("%w: stripe status %d %s", ErrRefundUncertain, status, kind)
	}
	if status != http.StatusOK {
		return "", fmt.Errorf("stripe status %d %s", status, kind)
	}
	id, _ := body["id"].(string)
	if !strings.HasPrefix(id, "re_") {
		return "", fmt.Errorf("%w: unexpected refund response", ErrRefundUncertain)
	}
	return id, nil
}

// invoicePayment returns the seat and payment intent of a seat invoice.
func invoicePayment(ctx context.Context, c *sql.Conn, invoice string) (seat, pi string, err error) {
	err = c.QueryRowContext(ctx, `SELECT seat_ref,COALESCE(NULLIF(payment_intent,''),(SELECT payment_intent FROM seat_invoice_payments WHERE invoice_id=?),'')
FROM seat_invoices WHERE invoice_id=?`, invoice, invoice).Scan(&seat, &pi)
	return seat, pi, err
}

func (s *Service) ledger() *payouts.Service { return payouts.New(s.Run, s.Now) }

// DeductedRefund refunds invoice (= payout order id) after deducting
// fees and cancels its seat. confirmAmount must equal the current quote
// (what the administrator saw). A succeeded refund returns its id again
// (idempotent); an uncertain one is retried with the same idempotency
// key.
func (s *Service) DeductedRefund(ctx context.Context, invoice string, confirmAmount int64, actor string) (status, refundID string, err error) {
	var row struct {
		status, refundID string
		amount           int64
	}
	found := false
	if err := s.Run(false, func(c *sql.Conn) error {
		err := c.QueryRowContext(ctx, `SELECT status,refund_id,amount_minor FROM seat_refunds WHERE invoice_id=?`, invoice).Scan(&row.status, &row.refundID, &row.amount)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		found = err == nil
		return err
	}); err != nil {
		return "", "", err
	}
	if found && row.status == RefundSucceeded {
		return RefundSucceeded, row.refundID, s.applyDeductedRefund(ctx, invoice, actor)
	}
	amount := confirmAmount
	if found && row.status != RefundFailed {
		// A refund was (maybe) sent: retry exactly that one.
		if row.amount != confirmAmount {
			return "", "", &Error{"refund_changed", "退款金额与已发起的退款不一致。", "The amount differs from the refund already started."}
		}
	} else {
		q, err := s.ledger().QuoteRefund(invoice)
		if err != nil {
			return "", "", err
		}
		if q.RefundableMinor != confirmAmount {
			return "", "", &Error{"refund_changed", "可退金额已变化，请重新确认。", "The refundable amount changed; confirm again."}
		}
	}
	var seat, pi, currency string
	if err := s.Run(true, func(c *sql.Conn) error {
		var err error
		seat, pi, err = invoicePayment(ctx, c, invoice)
		if errors.Is(err, sql.ErrNoRows) {
			return &Error{"refund_unknown", "找不到该订单的席位付款。", "No seat payment for this order."}
		}
		if err != nil {
			return err
		}
		if pi == "" && amount > 0 {
			return &Error{"refund_no_payment", "该订单没有可退款的付款记录。", "This order has no refundable payment on record."}
		}
		if err := c.QueryRowContext(ctx, `SELECT currency FROM seat_invoices WHERE invoice_id=?`, invoice).Scan(&currency); err != nil {
			return err
		}
		now := s.Now()
		if found {
			_, err = c.ExecContext(ctx, `UPDATE seat_refunds SET status=?,amount_minor=?,error='',actor=?,updated=? WHERE invoice_id=?`, RefundCreating, amount, actor, now, invoice)
			return err
		}
		_, err = c.ExecContext(ctx, `INSERT INTO seat_refunds(invoice_id,seat_ref,payment_intent,amount_minor,currency,status,actor,created,updated) VALUES(?,?,?,?,?,?,?,?,?)`,
			invoice, seat, pi, amount, currency, RefundCreating, actor, now, now)
		return err
	}); err != nil {
		return "", "", err
	}
	rid := ""
	if amount > 0 {
		key, ok := LoadKey(s.Root)
		refunder, can := s.client().(Refunder)
		if !ok || !can {
			s.markRefund(ctx, invoice, RefundFailed, "", "no usable Stripe key")
			return "", "", ErrNotAvailable
		}
		rid, err = refunder.CreateRefund(ctx, key, RefundParams{PaymentIntent: pi, Amount: amount,
			IdempotencyKey: "openwises-deducted-refund-" + invoice,
			Metadata:       [][2]string{{MetaKind, "deducted_refund"}, {"invoice_id", invoice}, {MetaOrderRef, seat}}})
		if err != nil {
			st := RefundFailed
			if errors.Is(err, ErrRefundUncertain) {
				st = RefundUncertain
			}
			s.markRefund(ctx, invoice, st, "", err.Error())
			s.logf("seatcheckout: deducted refund of %s: %s (%v)", invoice, st, err)
			return st, "", nil
		}
	}
	s.markRefund(ctx, invoice, RefundSucceeded, rid, "")
	return RefundSucceeded, rid, s.applyDeductedRefund(ctx, invoice, actor)
}

func (s *Service) markRefund(ctx context.Context, invoice, status, rid, msg string) {
	_ = s.Run(true, func(c *sql.Conn) error {
		_, err := c.ExecContext(ctx, `UPDATE seat_refunds SET status=?,refund_id=CASE WHEN ?<>'' THEN ? ELSE refund_id END,error=?,updated=? WHERE invoice_id=?`,
			status, rid, rid, truncateRunes(msg, 300), s.Now(), invoice)
		return err
	})
}

// applyDeductedRefund is the full cancellation (idempotent): ledger,
// seat revoked + cancel_now, invoice/order marked refunded, Stripe
// action run. A sharer-agreed refund settles its own amount in the
// ledger (payouts.ApplyAgreedRefund); every refund ends the seat.
func (s *Service) applyDeductedRefund(ctx context.Context, invoice, actor string) error {
	var kind string
	var amount int64
	if err := s.Run(false, func(c *sql.Conn) error {
		return c.QueryRowContext(ctx, `SELECT kind,amount_minor FROM seat_refunds WHERE invoice_id=?`, invoice).Scan(&kind, &amount)
	}); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if kind == RefundBySharer {
		if err := s.ledger().ApplyAgreedRefund(invoice, amount, actor); err != nil {
			return err
		}
	} else if err := s.ledger().ApplyDeductedRefund(invoice, actor); err != nil {
		return err
	}
	err := s.Run(true, func(c *sql.Conn) error {
		seat, _, err := invoicePayment(ctx, c, invoice)
		if err != nil {
			return err
		}
		o, err := loadOrder(ctx, c, `order_ref=?`, seat)
		if err != nil || o == nil {
			return err
		}
		now := s.Now()
		if _, err := c.ExecContext(ctx, `UPDATE seat_invoices SET refund_status='refunded' WHERE invoice_id=?`, invoice); err != nil {
			return err
		}
		if _, err := c.ExecContext(ctx, `UPDATE seat_orders SET refund_status='refunded',updated=? WHERE order_ref=?`, now, o.Ref); err != nil {
			return err
		}
		var st string
		_ = c.QueryRowContext(ctx, `SELECT status FROM seat_subscriptions WHERE seat_ref=?`, o.Ref).Scan(&st)
		if st == "revoked" {
			return nil
		}
		return revokeSeat(ctx, c, o, now)
	})
	if err != nil {
		return err
	}
	if _, perr := s.ProcessActions(ctx); perr != nil {
		s.logf("seatcheckout: pending Stripe actions: %v", perr)
	}
	return nil
}

// SharerRefund refunds amount (charge currency, 1 … the seat price) of
// invoice because its sharer agreed to (-15f: the platform does not
// refund; the sharer and the buyer settle it). The service fee and the
// processing fee are never refunded. Like every refund it ends the seat.
// The money comes out of the sharer's payout for the order; an order
// already paid out leaves the refunded part owed by the sharer (offset
// against later payouts). Audited (payouts.ApplyAgreedRefund). A
// succeeded refund returns its id again.
func (s *Service) SharerRefund(ctx context.Context, invoice, sharer string, amount int64) (status, refundID string, err error) {
	if sharer == "" || !invoiceIDRe.MatchString(invoice) {
		return "", "", ErrNoReceipt
	}
	actor := "sharer:" + sharer
	var row struct {
		status, refundID, kind string
		amount                 int64
	}
	found := false
	if err := s.Run(false, func(c *sql.Conn) error {
		err := c.QueryRowContext(ctx, `SELECT status,refund_id,amount_minor,kind FROM seat_refunds WHERE invoice_id=?`, invoice).Scan(&row.status, &row.refundID, &row.amount, &row.kind)
		if errors.Is(err, sql.ErrNoRows) || (err != nil && missingTable(err)) {
			return nil
		}
		found = err == nil
		return err
	}); err != nil {
		return "", "", err
	}
	if found && row.status != RefundFailed {
		if row.kind != RefundBySharer || row.amount != amount {
			return "", "", &Error{"refund_changed", "这笔订单已在退款中。", "A refund of this order is already in progress."}
		}
		if row.status == RefundSucceeded {
			return RefundSucceeded, row.refundID, s.applyDeductedRefund(ctx, invoice, actor)
		}
	} else if _, err := s.ledger().AgreedRefundCheck(invoice, sharer, amount); err != nil {
		return "", "", err
	}
	var pi string
	if err := s.Run(true, func(c *sql.Conn) error {
		seat, p, err := invoicePayment(ctx, c, invoice)
		if errors.Is(err, sql.ErrNoRows) {
			return &Error{"refund_unknown", "找不到该订单的付款。", "No payment for this order."}
		}
		if err != nil {
			return err
		}
		var owner string
		if err := c.QueryRowContext(ctx, `SELECT owner_uid FROM seat_orders WHERE order_ref=?`, seat).Scan(&owner); err != nil || owner != sharer {
			return &Error{"refund_unknown", "找不到该订单的付款。", "No payment for this order."}
		}
		if p == "" {
			return &Error{"refund_no_payment", "该订单没有可退款的付款记录。", "This order has no refundable payment on record."}
		}
		pi = p
		var currency string
		if err := c.QueryRowContext(ctx, `SELECT currency FROM seat_invoices WHERE invoice_id=?`, invoice).Scan(&currency); err != nil {
			return err
		}
		now := s.Now()
		if found {
			_, err = c.ExecContext(ctx, `UPDATE seat_refunds SET status=?,amount_minor=?,kind=?,error='',actor=?,updated=? WHERE invoice_id=?`, RefundCreating, amount, RefundBySharer, actor, now, invoice)
			return err
		}
		_, err = c.ExecContext(ctx, `INSERT INTO seat_refunds(invoice_id,seat_ref,payment_intent,amount_minor,currency,status,actor,created,updated,kind) VALUES(?,?,?,?,?,?,?,?,?,?)`,
			invoice, seat, pi, amount, currency, RefundCreating, actor, now, now, RefundBySharer)
		return err
	}); err != nil {
		return "", "", err
	}
	key, ok := LoadKey(s.Root)
	refunder, can := s.client().(Refunder)
	if !ok || !can {
		s.markRefund(ctx, invoice, RefundFailed, "", "no usable Stripe key")
		return "", "", ErrNotAvailable
	}
	rid, err := refunder.CreateRefund(ctx, key, RefundParams{PaymentIntent: pi, Amount: amount,
		IdempotencyKey: "openwises-sharer-refund-" + invoice + "-" + strconv.FormatInt(amount, 10),
		Metadata:       [][2]string{{MetaKind, "sharer_refund"}, {"invoice_id", invoice}}})
	if err != nil {
		st := RefundFailed
		if errors.Is(err, ErrRefundUncertain) {
			st = RefundUncertain
		}
		s.markRefund(ctx, invoice, st, "", err.Error())
		s.logf("seatcheckout: sharer refund of %s: %s (%v)", invoice, st, err)
		return st, "", nil
	}
	s.markRefund(ctx, invoice, RefundSucceeded, rid, "")
	return RefundSucceeded, rid, s.applyDeductedRefund(ctx, invoice, actor)
}

// deductedRefundEvent recognises charge.refunded of our deducted
// refund: the charge's refunded total equals our amount. It completes
// an uncertain refund.
func (s *Service) deductedRefundEvent(ctx context.Context, invoice string, obj *eventObject) (bool, error) {
	var status, rid string
	var amount int64
	err := s.Run(false, func(c *sql.Conn) error {
		return c.QueryRowContext(ctx, `SELECT status,refund_id,amount_minor FROM seat_refunds WHERE invoice_id=?`, invoice).Scan(&status, &rid, &amount)
	})
	if errors.Is(err, sql.ErrNoRows) || (err != nil && missingTable(err)) {
		return false, nil
	}
	if err != nil || status == RefundFailed {
		return false, err
	}
	// The charge's refunded total must be exactly our refund: a later
	// extra refund (e.g. the rest refunded in the dashboard) is not ours.
	if obj.AmountRefunded != amount {
		return false, nil
	}
	for _, r := range obj.Refunds.Data {
		if rid == "" && strings.HasPrefix(r.ID, "re_") && r.Amount == amount {
			rid = r.ID
		}
	}
	if status != RefundSucceeded {
		s.markRefund(ctx, invoice, RefundSucceeded, rid, "")
	}
	return true, s.applyDeductedRefund(ctx, invoice, "stripe-webhook")
}

// callBody is call with the decoded JSON body (refund id).
func (h HTTPClient) callBody(ctx context.Context, key, method, path string, form url.Values, idem string) (int, string, map[string]any, error) {
	endpoint := h.Endpoint
	if endpoint == "" {
		endpoint = "https://api.stripe.com"
	}
	client := h.HTTP
	if client == nil {
		client = &http.Client{Timeout: 20 * time.Second}
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint+path, strings.NewReader(form.Encode()))
	if err != nil {
		return 0, "", nil, err
	}
	req.Header.Set("Authorization", "Bearer "+key)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if idem != "" {
		req.Header.Set("Idempotency-Key", idem)
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, "", nil, fmt.Errorf("stripe request: %w", scrub(err, key))
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	var body map[string]any
	_ = json.Unmarshal(raw, &body)
	kind := ""
	if e, ok := body["error"].(map[string]any); ok {
		t, _ := e["type"].(string)
		c, _ := e["code"].(string)
		kind = t + "/" + c
	}
	return resp.StatusCode, kind, body, nil
}
