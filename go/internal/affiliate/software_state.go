package affiliate

// Software commissions are derived from the customer payment ledger. Historical
// caller-only installations retain their original contract; the presence of the
// order table permanently selects the stronger contract (an empty/broken ledger
// is never a reason to trust a caller's amount).
import (
	"context"
	"database/sql"
	"errors"
	"math"
	"strings"

	"openwises/platform/internal/licensing"
	"openwises/platform/internal/paymentprotocol"
	"openwises/platform/internal/paymentsvc"
)

const sourceHoldNote = "manual_hold: software payment requires reconciliation"

type softwareSource struct {
	legacy, canonicalTier, valid, terminal, paid bool
	owner, order, currency                       string
	amount                                       int64
}

func softwareTerminal(state string) bool {
	return state == "refunded" || state == "disputed_lost" || state == "canceled_admin" || state == "canceled"
}

func (s *Service) softwareSourceFor(ctx context.Context, q queryer, owner, order string, now int64) (softwareSource, error) {
	v := softwareSource{owner: owner, order: order}
	var kind string
	err := q.QueryRowContext(ctx, "SELECT type FROM main.sqlite_master WHERE name='central_payment_orders'").Scan(&kind)
	if errors.Is(err, sql.ErrNoRows) {
		if s.softwareLedgerRequired.Load() {
			return v, &Error{Msg: "Software payment ledger requires review."}
		}
		v.legacy = true
		return v, nil
	}
	if err != nil {
		return v, err
	}
	s.softwareLedgerRequired.Store(true)
	if kind != "table" {
		return v, &Error{Msg: "Software payment ledger requires review."}
	}
	// Tier authority and its historical commission rules belong to the existing
	// platform subscription path, never the generic software terminal hook.
	if order == licensing.TierOrderID(owner) {
		v.canonicalTier = true
		return v, nil
	}
	var provider, profile, env, revision, hash, product, state, ref, payKind, offerID, planName, interval string
	var days, slots, intervalCount int64
	err = q.QueryRowContext(ctx, `SELECT owner_id,amount,currency,provider,provider_account,environment,offer_revision,context_hash,product_ref,state,provider_ref,kind,days,max_instances,offer_id,plan_name,interval,interval_count FROM central_payment_orders WHERE id=?`, order).Scan(&v.owner, &v.amount, &v.currency, &provider, &profile, &env, &revision, &hash, &product, &state, &ref, &payKind, &days, &slots, &offerID, &planName, &interval, &intervalCount)
	if errors.Is(err, sql.ErrNoRows) {
		return v, nil
	}
	if err != nil {
		return v, err
	}
	v.terminal = softwareTerminal(state)
	if v.owner == owner && product == licensing.TierProductRef {
		v.canonicalTier = true
		return v, nil
	}
	if v.owner != owner || v.amount <= 0 || v.amount > 10000000 || (v.currency != "usd" && v.currency != "eur" && v.currency != "gbp") || product == "" || product == licensing.TierProductRef || env != "live" || (payKind != "once" && payKind != "subscription") || days <= 0 || slots <= 0 || days > 3650 || slots > 100 {
		return v, nil
	}
	quoted, e := paymentsvc.OfferRevision(paymentsvc.Offer{ID: offerID, ProductRef: product, Name: planName, Amount: v.amount, Currency: v.currency, Kind: payKind, Interval: interval, IntervalCount: intervalCount, Days: days, MaxInstances: slots, Enabled: true})
	if e != nil || quoted != revision {
		return v, nil
	}
	want, err := paymentprotocol.OrderContextHash(provider, profile, env, revision)
	if err != nil || hash != want {
		return v, nil
	}
	// A receipt and its order/context are the durable collection identity.
	// NOW checkout ref is an invoice id, not its distinct payment id.
	if payKind == "once" {
		receiptRows, e := q.QueryContext(ctx, `SELECT receipt_id,amount,currency,period_end,state,created,context_hash FROM central_payment_receipts WHERE provider=? AND order_id=? ORDER BY created,receipt_id LIMIT 2`, provider, order)
		if e != nil {
			return v, e
		}
		count := 0
		for receiptRows.Next() {
			var ri, rc, rs, rh string
			var ra, rp, rt int64
			if e = receiptRows.Scan(&ri, &ra, &rc, &rp, &rs, &rt, &rh); e != nil {
				receiptRows.Close()
				return v, e
			}
			count++
			if validOnceReceipt(provider, ri, ref) && ra == v.amount && rc == v.currency && rp == 0 && rh == hash && rt >= 0 && rt <= now && (rs == "verified" || rs == "refunded" || rs == "disputed_lost") {
				v.paid = true
			}
		}
		if e = receiptRows.Err(); e != nil {
			receiptRows.Close()
			return v, e
		}
		receiptRows.Close()
		if count > 1 {
			return v, nil
		}
	}

	var fOwner, fOrder, fProduct, fProvider, receipt, fCurrency, fHash string
	var amount, period, fDays, fSlots, created int64
	err = q.QueryRowContext(ctx, `SELECT owner_id,order_id,product_ref,receipt_provider,receipt_id,amount,currency,period_end,days,max_instances,created,context_hash FROM central_payment_facts WHERE order_id=? ORDER BY created,id LIMIT 1`, order).Scan(&fOwner, &fOrder, &fProduct, &fProvider, &receipt, &amount, &fCurrency, &period, &fDays, &fSlots, &created, &fHash)
	if errors.Is(err, sql.ErrNoRows) {
		return v, nil
	}
	if err != nil {
		return v, err
	}
	if fOwner != owner || fOrder != order || fProduct != product || fProvider != provider || amount != v.amount || fCurrency != v.currency || fDays != days || fSlots != slots || fHash != hash || created < 0 || created > now {
		return v, nil
	}
	var rOrder, rCurrency, rState, rHash string
	var rAmount, rPeriod, rCreated int64
	err = q.QueryRowContext(ctx, `SELECT order_id,amount,currency,period_end,state,created,context_hash FROM central_payment_receipts WHERE provider=? AND receipt_id=?`, provider, receipt).Scan(&rOrder, &rAmount, &rCurrency, &rPeriod, &rState, &rCreated, &rHash)
	if errors.Is(err, sql.ErrNoRows) {
		return v, nil
	}
	if err != nil {
		return v, err
	}
	if rOrder != order || rAmount != amount || rCurrency != v.currency || rPeriod != period || rHash != hash || rCreated != created {
		return v, nil
	}
	if payKind == "once" {
		if !validOnceReceipt(provider, receipt, ref) || period != 0 {
			return v, nil
		}
	} else {
		if provider != "stripe" || !strings.HasPrefix(receipt, "invoice:") || period <= created || period > created+400*86400 {
			return v, nil
		}
		// The checkout cs_ remains the order provider_ref. The durable subscription
		// map is keyed by sub_; require exactly one immutable owner/customer binding.
		rr, e := q.QueryContext(ctx, `SELECT id,owner_id,customer_id FROM central_payment_subscriptions WHERE order_id=? ORDER BY id LIMIT 2`, order)
		if e != nil {
			return v, e
		}
		count := 0
		bound := false
		for rr.Next() {
			var sid, buyer, customer string
			if e = rr.Scan(&sid, &buyer, &customer); e != nil {
				rr.Close()
				return v, e
			}
			count++
			_, se := paymentprotocol.SafeRef(sid)
			_, ce := paymentprotocol.SafeRef(customer)
			bound = se == nil && ce == nil && strings.HasPrefix(sid, "sub_") && buyer == owner
		}
		if e = rr.Err(); e != nil {
			rr.Close()
			return v, e
		}
		rr.Close()
		if count != 1 || !bound {
			return v, nil
		}
	}

	v.paid = rState == "verified" || rState == "refunded" || rState == "disputed_lost"
	v.valid = state == "verified" && rState == "verified"
	return v, nil
}

func (s *Service) commissionSourceValid(ctx context.Context, q queryer, m *Commission) (bool, error) {
	v, err := s.softwareSourceFor(ctx, q, m.ReferredUser, m.OrderID, s.a.Now())
	if err != nil {
		return false, err
	}
	if v.legacy || v.canonicalTier {
		return true, nil
	}
	if !v.valid || v.amount != m.OrderAmount || v.currency != m.Currency || m.Amount <= 0 || m.PctBP < 0 || m.PctBP > 10000 || m.OrderAmount > math.MaxInt64/10000 || m.Amount != m.OrderAmount*m.PctBP/10000 {
		return false, nil
	}
	var order, outcome, beneficiary string
	err = q.QueryRowContext(ctx, `SELECT order_id,outcome,affiliate_user FROM affiliate_first_payments WHERE referred_user=?`, m.ReferredUser).Scan(&order, &outcome, &beneficiary)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return order == m.OrderID && outcome == "commission" && beneficiary == m.AffiliateUser, nil
}

// ReverseSoftwareOrderInTx is the payment engine's terminal callback. It must
// run on the same customer transaction as the verified refund/revoke. A payout
// allocation is money in flight: preserve it and mark a reconciliation hold.
func (s *Service) ReverseSoftwareOrderInTx(tx *sql.Tx, orderID, reason string) error {
	if s == nil || tx == nil || !softwareTerminal(reason) {
		return &Error{Msg: "Invalid software reversal."}
	}
	ctx := context.Background()
	var owner, product string
	if err := tx.QueryRowContext(ctx, `SELECT owner_id,product_ref FROM central_payment_orders WHERE id=?`, orderID).Scan(&owner, &product); err != nil {
		return err
	}
	if paymentsvc.IsReservedOrder(orderID, owner, product) {
		return nil
	}
	v, err := s.softwareSourceFor(ctx, tx, owner, orderID, s.a.Now())
	if err != nil {
		return err
	}
	if !v.terminal {
		return &Error{Msg: "Software payment is not terminal."}
	}
	// A verified first payment that was refunded before the accrual hook must
	// still consume the first-payment decision. Expired unpaid intents do not.
	if v.paid {
		first, e := firstPayment(ctx, tx, owner, orderID)
		if e != nil {
			return e
		}
		if first {
			var referrer string
			e = tx.QueryRowContext(ctx, `SELECT affiliate_user FROM affiliate_refs WHERE referred_user=?`, owner).Scan(&referrer)
			if e != nil && !errors.Is(e, sql.ErrNoRows) {
				return e
			}
			if e == nil {
				if _, e = tx.ExecContext(ctx, `INSERT OR IGNORE INTO affiliate_first_payments(referred_user,affiliate_user,order_id,outcome,at) VALUES(?,?,?,'payment_reversed',?)`, owner, referrer, orderID, s.a.Now()); e != nil {
					return e
				}
			}
		}
	}
	if _, err = tx.ExecContext(ctx, `UPDATE affiliate_first_payments SET outcome='payment_reversed' WHERE referred_user=? AND order_id=?`, owner, orderID); err != nil {
		return err
	}
	m, err := scanCommission(tx.QueryRowContext(ctx, "SELECT "+commissionCols+" FROM affiliate_commissions WHERE order_id=?", orderID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if m.PayoutRequestID == nil && m.PaidAt == nil {
		_, err = tx.ExecContext(ctx, `UPDATE affiliate_commissions SET status='reversed',note=? WHERE id=?`, sourceHoldNote, m.ID)
	} else {
		_, err = tx.ExecContext(ctx, `UPDATE affiliate_commissions SET note=? WHERE id=?`, sourceHoldNote, m.ID)
		if err == nil && m.PayoutRequestID != nil {
			_, err = tx.ExecContext(ctx, `UPDATE affiliate_payout_requests SET note=? WHERE id=?`, sourceHoldNote, *m.PayoutRequestID)
		}
	}
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO auth_audit(actor,action,at) VALUES('payment-engine',?,?)`, "affiliate.software_terminal:"+orderID+":"+reason, s.a.Now())
	return err
}

func (s *Service) payoutBacking(ctx context.Context, q queryer, req *PayoutRequest) (bool, error) {
	if req == nil || req.Amount <= 0 {
		return false, nil
	}
	rows, err := q.QueryContext(ctx, "SELECT "+commissionCols+" FROM affiliate_commissions WHERE payout_request_id=? ORDER BY id LIMIT 10001", req.ID)
	if err != nil {
		return false, err
	}
	items, err := scanCommissions(rows)
	if err != nil {
		return false, err
	}
	if len(items) == 0 || len(items) > 10000 {
		return false, nil
	}
	var sum int64
	for _, m := range items {
		if m.AffiliateUser != req.AffiliateUser || m.Currency != req.Currency || m.Status != "paid" || m.PaidAt != nil || m.Amount <= 0 || m.Amount > req.Amount || sum > req.Amount-m.Amount {
			return false, nil
		}
		ok, e := s.commissionSourceValid(ctx, q, m)
		if e != nil {
			return false, e
		}
		if !ok {
			return false, nil
		}
		sum += m.Amount
	}
	return sum == req.Amount, nil
}

// ValidatePayoutBacking gives management the same stable view used at the
// submission boundary. Core money methods independently recheck under their
// own writer fence; a UI preflight is never the authority to submit.
func (s *Service) ValidatePayoutBacking(ctx context.Context, id int64, owner, currency string, amount int64) (bool, error) {
	var ok bool
	err := s.tx(ctx, true, func(c *sql.Conn) error {
		r, e := payoutRequestByID(ctx, c, id)
		if e != nil {
			return e
		}
		if r == nil || r.AffiliateUser != owner || r.Currency != currency || r.Amount != amount {
			return nil
		}
		ok, e = s.payoutBacking(ctx, c, r)
		return e
	})
	return ok, err
}

func (s *Service) releasePayout(ctx context.Context, q queryer, id int64) error {
	rows, err := q.QueryContext(ctx, "SELECT "+commissionCols+" FROM affiliate_commissions WHERE payout_request_id=? ORDER BY id LIMIT 10001", id)
	if err != nil {
		return err
	}
	items, err := scanCommissions(rows)
	if err != nil {
		return err
	}
	if len(items) > 10000 {
		return &Error{Msg: "Payout requires reconciliation."}
	}
	for _, m := range items {
		if m.PaidAt != nil {
			return &Error{Msg: "A paid commission cannot be released."}
		}
		ok, e := s.commissionSourceValid(ctx, q, m)
		if e != nil {
			return e
		}
		status, note := "approved", m.Note
		if !ok {
			status = "reversed"
			n := sourceHoldNote
			note = &n
		}
		if _, e = q.ExecContext(ctx, `UPDATE affiliate_commissions SET status=?,payout_request_id=NULL,note=? WHERE id=? AND paid_at IS NULL`, status, note, m.ID); e != nil {
			return e
		}
	}
	return nil
}

func sameNullableText(a, b *string) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

func validOnceReceipt(provider, receipt, checkoutRef string) bool {
	if provider == "stripe" {
		return receipt == "checkout:"+checkoutRef
	}
	if provider != "nowpayments" || !strings.HasPrefix(receipt, "payment:") {
		return false
	}
	_, err := paymentprotocol.SafeRef(strings.TrimPrefix(receipt, "payment:"))
	return err == nil
}

// RequireSoftwareLedger pins production composition to the verified software
// ledger. The pin is monotonic and concurrency-safe: deleting a table cannot
// downgrade an already initialized service into its caller-only legacy mode.
func (s *Service) RequireSoftwareLedger() { s.softwareLedgerRequired.Store(true) }
