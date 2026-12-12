package seatcheckout

// bans.go — the seat side of account bans (-14b, Kris 2026-11-22):
//   - a banned sharer's nodes take no new orders, renewals or manual seats
//     (quote / ResumeRenewal / checkNode refuse with the neutral errors);
//   - buyer permanent: every seat of the buyer is revoked WITHOUT refund
//     (RevokeCustomerSeats);
//   - sharer wind-down: every renewing seat on their nodes stops renewing
//     (StopOwnerRenewals, cancel_reason "sharer_banned"), undone on 「误判」
//     (ResumeOwnerRenewals);
//   - 「立即终止」: every active buyer is refunded pro rata for the remaining
//     days and the seat revoked (TerminateOwnerSeats).

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"openwises/platform/internal/bans"
)

// ErrRestricted is the neutral refusal of a banned sharer's seat change.
var ErrRestricted = &Error{bans.ErrRestricted.Code, bans.ErrRestricted.Zh, bans.ErrRestricted.En}

// ErrNotForSale: the node takes no orders right now (never says why).
var ErrNotForSale = &Error{"not_for_sale", "该节点暂不出售。", "This node is not for sale right now."}

// ReasonSharerBanned is the cancel_reason of renewals stopped by a ban.
const ReasonSharerBanned = "sharer_banned"

const liveSeat = `revoked_at=0 AND status IN ('active','past_due','trialing','incomplete')`

const ownerNodes = `(SELECT instance_id FROM license_authority_bindings WHERE owner_id=?)`

func (s *Service) seatRefs(ctx context.Context, c *sql.Conn, q string, args ...any) ([]string, error) {
	rows, err := c.QueryContext(ctx, q, args...)
	if err != nil {
		if missingTable(err) {
			return nil, nil
		}
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var r string
		if err := rows.Scan(&r); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// RevokeCustomerSeats ends every seat of customer now, without refund:
// paid seats get a revoke delivery and an immediate Stripe cancel, manual
// seats a revoke delivery. It returns how many seats it revoked.
func (s *Service) RevokeCustomerSeats(ctx context.Context, customer, actor string) (int, error) {
	n := 0
	err := s.Run(true, func(c *sql.Conn) error {
		now := s.Now()
		refs, err := s.seatRefs(ctx, c, `SELECT seat_ref FROM seat_market WHERE customer_id=? UNION SELECT seat_ref FROM seat_manual WHERE customer_id=?`, customer, customer)
		if err != nil {
			return err
		}
		for _, ref := range refs {
			var st string
			var revoked int64
			err := c.QueryRowContext(ctx, `SELECT status,revoked_at FROM seat_subscriptions WHERE seat_ref=?`, ref).Scan(&st, &revoked)
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return err
			}
			if st == "revoked" || st == "canceled" || revoked != 0 {
				continue
			}
			o, err := loadOrder(ctx, c, `order_ref=?`, ref)
			if err != nil {
				return err
			}
			if o == nil {
				continue
			}
			if err := revokeSeat(ctx, c, o, now); err != nil {
				return err
			}
			if isManual(ctx, c, ref) {
				if _, err := c.ExecContext(ctx, `UPDATE seat_subscriptions SET pending_action='' WHERE seat_ref=? AND subscription_id=''`, ref); err != nil {
					return err
				}
			}
			n++
		}
		if n > 0 {
			return bans.Audit(ctx, c, actor, fmt.Sprintf("ban.buyer_seats_revoked:%s:%d", customer, n), now)
		}
		return nil
	})
	if err != nil {
		return n, err
	}
	if _, perr := s.ProcessActions(ctx); perr != nil {
		s.logf("seatcheckout: pending Stripe actions: %v", perr)
	}
	return n, nil
}

func isManual(ctx context.Context, c *sql.Conn, ref string) bool {
	var n int
	return c.QueryRowContext(ctx, `SELECT count(*) FROM seat_manual WHERE seat_ref=?`, ref).Scan(&n) == nil && n > 0
}

// StopOwnerRenewals queues cancel_at_period_end on every renewing paid
// seat of owner's nodes (buyers keep the paid period). It returns how
// many seats it marked.
func (s *Service) StopOwnerRenewals(ctx context.Context, owner string) (int, error) {
	var n int64
	err := s.Run(true, func(c *sql.Conn) error {
		res, err := c.ExecContext(ctx, `UPDATE seat_subscriptions SET pending_action='cancel_at_period_end',cancel_reason=?,action_attempts=0,action_error='',updated=?
WHERE instance_id IN `+ownerNodes+` AND `+liveSeat+` AND subscription_id<>'' AND cancel_at_period_end=0 AND pending_action=''`, ReasonSharerBanned, s.Now(), owner)
		if err != nil {
			return err
		}
		n, _ = res.RowsAffected()
		return nil
	})
	if err != nil {
		return 0, err
	}
	if _, perr := s.ProcessActions(ctx); perr != nil {
		s.logf("seatcheckout: pending Stripe actions: %v", perr)
	}
	return int(n), nil
}

// ResumeOwnerRenewals undoes StopOwnerRenewals (「误判」): seats whose
// renewal the ban stopped renew again (a cancel not yet sent is
// withdrawn; a sent one is resumed at Stripe).
func (s *Service) ResumeOwnerRenewals(ctx context.Context, owner string) (int, error) {
	var n int64
	err := s.Run(true, func(c *sql.Conn) error {
		now := s.Now()
		res, err := c.ExecContext(ctx, `UPDATE seat_subscriptions SET pending_action='',cancel_reason='',action_attempts=0,action_error='',updated=?
WHERE instance_id IN `+ownerNodes+` AND cancel_reason=? AND pending_action='cancel_at_period_end' AND cancel_at_period_end=0`, now, owner, ReasonSharerBanned)
		if err != nil {
			return err
		}
		a, _ := res.RowsAffected()
		res, err = c.ExecContext(ctx, `UPDATE seat_subscriptions SET pending_action='resume',action_attempts=0,action_error='',updated=?
WHERE instance_id IN `+ownerNodes+` AND cancel_reason=? AND cancel_at_period_end=1 AND `+liveSeat+` AND period_end>? AND pending_action IN ('','cancel_at_period_end')`, now, owner, ReasonSharerBanned, now)
		if err != nil {
			return err
		}
		b, _ := res.RowsAffected()
		n = a + b
		return nil
	})
	if err != nil {
		return 0, err
	}
	if _, perr := s.ProcessActions(ctx); perr != nil {
		s.logf("seatcheckout: pending Stripe actions: %v", perr)
	}
	return int(n), nil
}

// OwnerSeatsLeft reports the active seats (paid and manual) on owner's
// nodes and the latest end among them (end_at of a wind-down).
func (s *Service) OwnerSeatsLeft(ctx context.Context, owner string) (active int, lastEnd int64, err error) {
	err = s.Run(false, func(c *sql.Conn) error {
		now := s.Now()
		var n int
		var end sql.NullInt64
		if e := c.QueryRowContext(ctx, `SELECT count(*),MAX(period_end) FROM seat_subscriptions WHERE instance_id IN `+ownerNodes+` AND `+liveSeat+` AND period_end>?`, owner, now).Scan(&n, &end); e != nil {
			if missingTable(e) {
				return nil
			}
			return e
		}
		active, lastEnd = n, end.Int64
		// Manual seats not yet started count with their planned end.
		var m int
		var mend sql.NullInt64
		if e := c.QueryRowContext(ctx, `SELECT count(*),MAX(d.period_end) FROM seat_manual sm JOIN seat_deliveries d ON d.seat_ref=sm.seat_ref
WHERE sm.instance_id IN `+ownerNodes+` AND sm.granted=0 AND d.kind='grant' AND d.period_end>?`, owner, now).Scan(&m, &mend); e == nil {
			active += m
			if mend.Int64 > lastEnd {
				lastEnd = mend.Int64
			}
		}
		return nil
	})
	return active, lastEnd, err
}

// OwnerBuyerEnd is one active seat on a banned sharer's node (the
// sharer's read-only status notice: remaining dates only, no buyer data).
type OwnerBuyerEnd struct {
	InstanceID string
	PeriodEnd  int64
	Manual     bool
}

// OwnerBuyerEnds lists the active seats of owner's nodes (≤ 200).
func (s *Service) OwnerBuyerEnds(ctx context.Context, owner string) ([]OwnerBuyerEnd, error) {
	var out []OwnerBuyerEnd
	err := s.Run(false, func(c *sql.Conn) error {
		rows, err := c.QueryContext(ctx, `SELECT instance_id,period_end,subscription_id='' FROM seat_subscriptions WHERE instance_id IN `+ownerNodes+` AND `+liveSeat+` AND period_end>? ORDER BY period_end LIMIT 200`, owner, s.Now())
		if err != nil {
			if missingTable(err) {
				return nil
			}
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var x OwnerBuyerEnd
			if err := rows.Scan(&x.InstanceID, &x.PeriodEnd, &x.Manual); err != nil {
				return err
			}
			out = append(out, x)
		}
		return rows.Err()
	})
	return out, err
}

// TerminationRefund is one pro-rata refund of 「立即终止」.
type TerminationRefund struct {
	Seat, Invoice, Currency, Status string
	AmountMinor                     int64
}

// ProRata is paid × remaining / (period_end − paid_at), rounded down,
// never above paid and never negative.
func ProRata(paid, paidAt, periodEnd, now int64) int64 {
	if paid <= 0 || periodEnd <= now {
		return 0
	}
	span := periodEnd - paidAt
	if span <= 0 {
		return paid
	}
	left := periodEnd - now
	if left >= span {
		return paid
	}
	return paid * left / span
}

// TerminateOwnerSeats is 「立即终止」: every active seat on owner's nodes
// ends now; a paid seat's buyer gets the remaining days of the current
// invoice back (Stripe refund, idempotency key per invoice; the order's
// sharer share becomes 0 in the ledger), a manual seat is revoked.
// Refund failures are reported back and left for the administrator.
func (s *Service) TerminateOwnerSeats(ctx context.Context, owner, actor string) ([]TerminationRefund, error) {
	type item struct {
		seat, invoice, pi, currency string
		amount, paidAt, end         int64
		manual                      bool
	}
	var items []item
	now := s.Now()
	if err := s.Run(false, func(c *sql.Conn) error {
		rows, err := c.QueryContext(ctx, `SELECT s.seat_ref,s.subscription_id='',s.period_end,COALESCE((SELECT i.invoice_id FROM seat_invoices i WHERE i.seat_ref=s.seat_ref AND i.refund_status='' ORDER BY i.period_end DESC LIMIT 1),'')
FROM seat_subscriptions s WHERE s.instance_id IN `+ownerNodes+` AND s.revoked_at=0 AND s.status IN ('active','past_due','trialing','incomplete') AND s.period_end>?`, owner, now)
		if err != nil {
			if missingTable(err) {
				return nil
			}
			return err
		}
		for rows.Next() {
			var x item
			if err := rows.Scan(&x.seat, &x.manual, &x.end, &x.invoice); err != nil {
				rows.Close()
				return err
			}
			items = append(items, x)
		}
		rows.Close()
		for i := range items {
			if items[i].invoice == "" {
				continue
			}
			var pe int64
			if err := c.QueryRowContext(ctx, `SELECT amount_minor,currency,paid_at,period_end FROM seat_invoices WHERE invoice_id=?`, items[i].invoice).Scan(&items[i].amount, &items[i].currency, &items[i].paidAt, &pe); err != nil {
				return err
			}
			if pe > 0 {
				items[i].end = pe
			}
			_, items[i].pi, _ = invoicePayment(ctx, c, items[i].invoice)
		}
		return nil
	}); err != nil {
		return nil, err
	}
	var out []TerminationRefund
	for _, x := range items {
		r := TerminationRefund{Seat: x.seat, Invoice: x.invoice, Currency: x.currency}
		if x.invoice != "" && !x.manual {
			r.AmountMinor = ProRata(x.amount, x.paidAt, x.end, now)
			r.Status = s.banRefund(ctx, x.seat, x.invoice, x.pi, x.currency, r.AmountMinor, actor)
		} else {
			r.Status = "revoked"
		}
		if r.Status == RefundSucceeded || r.Status == "revoked" {
			if err := s.revokeRef(ctx, x.seat); err != nil {
				return out, err
			}
		}
		out = append(out, r)
	}
	if _, perr := s.ProcessActions(ctx); perr != nil {
		s.logf("seatcheckout: pending Stripe actions: %v", perr)
	}
	return out, nil
}

func (s *Service) revokeRef(ctx context.Context, seat string) error {
	return s.Run(true, func(c *sql.Conn) error {
		o, err := loadOrder(ctx, c, `order_ref=?`, seat)
		if err != nil || o == nil {
			return err
		}
		var st string
		_ = c.QueryRowContext(ctx, `SELECT status FROM seat_subscriptions WHERE seat_ref=?`, seat).Scan(&st)
		if st == "revoked" {
			return nil
		}
		if err := revokeSeat(ctx, c, o, s.Now()); err != nil {
			return err
		}
		_, err = c.ExecContext(ctx, `UPDATE seat_subscriptions SET pending_action='' WHERE seat_ref=? AND subscription_id=''`, seat)
		return err
	})
}

// banRefund makes (or repeats) the pro-rata refund of one invoice and
// records it in seat_refunds, so the charge.refunded webhook is
// recognised as ours. It returns the refund status.
func (s *Service) banRefund(ctx context.Context, seat, invoice, pi, currency string, amount int64, actor string) string {
	var status string
	_ = s.Run(false, func(c *sql.Conn) error {
		return c.QueryRowContext(ctx, `SELECT status FROM seat_refunds WHERE invoice_id=?`, invoice).Scan(&status)
	})
	if status == RefundSucceeded {
		return status
	}
	now := s.Now()
	if err := s.Run(true, func(c *sql.Conn) error {
		_, err := c.ExecContext(ctx, `INSERT INTO seat_refunds(invoice_id,seat_ref,payment_intent,amount_minor,currency,status,actor,created,updated) VALUES(?,?,?,?,?,?,?,?,?)
ON CONFLICT(invoice_id) DO UPDATE SET status=excluded.status,amount_minor=excluded.amount_minor,error='',actor=excluded.actor,updated=excluded.updated`,
			invoice, seat, pi, amount, currency, RefundCreating, actor, now, now)
		return err
	}); err != nil {
		return RefundFailed
	}
	rid := ""
	if amount > 0 {
		key, ok := LoadKey(s.Root)
		refunder, can := s.client().(Refunder)
		if !ok || !can || pi == "" {
			s.markRefund(ctx, invoice, RefundFailed, "", "no usable Stripe key or payment")
			return RefundFailed
		}
		var err error
		rid, err = refunder.CreateRefund(ctx, key, RefundParams{PaymentIntent: pi, Amount: amount,
			IdempotencyKey: "openwises-ban-refund-" + invoice,
			Metadata:       [][2]string{{MetaKind, "ban_refund"}, {"invoice_id", invoice}, {MetaOrderRef, seat}}})
		if err != nil {
			st := RefundFailed
			if errors.Is(err, ErrRefundUncertain) {
				st = RefundUncertain
			}
			s.markRefund(ctx, invoice, st, "", err.Error())
			return st
		}
	}
	s.markRefund(ctx, invoice, RefundSucceeded, rid, "")
	// Ledger: the sharer's share of this order is 0 (the platform keeps
	// its service fee); without a recorded Stripe fee yet the order is
	// simply cancelled as refunded.
	if err := s.ledger().ApplyDeductedRefund(invoice, actor); err != nil {
		if _, err := s.ledger().SetRefund(invoice, "refunded", false); err != nil {
			s.logf("seatcheckout: ban refund ledger of %s: %v", invoice, err)
		}
	}
	_ = s.Run(true, func(c *sql.Conn) error {
		if _, err := c.ExecContext(ctx, `UPDATE seat_invoices SET refund_status='refunded' WHERE invoice_id=?`, invoice); err != nil {
			return err
		}
		_, err := c.ExecContext(ctx, `UPDATE seat_orders SET refund_status='refunded',updated=? WHERE order_ref=?`, s.Now(), seat)
		return err
	})
	return RefundSucceeded
}
