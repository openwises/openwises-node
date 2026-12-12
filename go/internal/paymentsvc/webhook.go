package paymentsvc

import (
	"database/sql"
	"strings"

	"openwises/platform/internal/paymentprotocol"
)

func (s *PersistentService) Webhook(provider string, body []byte, signature string) (string, error) {
	if !knownProvider(provider) {
		return "", paymentError("Unsupported payment provider")
	}
	cfg, e := s.Config(provider)
	if e != nil {
		return "", e
	}
	if !s.testAllowed(cfg) {
		return "", paymentError("Test payments cannot create live software entitlements")
	}
	api := s.api(cfg)
	proof := map[string]bool{}
	invoices := map[string]map[string]any{}
	ports := paymentprotocol.Ports{}
	ports.API = func(p, method, path string, data map[string]any, key string) (map[string]any, error) {
		m, e := api(p, method, path, data, key)
		if e != nil {
			return nil, e
		}
		if p == "stripe" && method == "GET" {
			if strings.HasPrefix(path, "invoices/") {
				_, proof["invoice:"+text(m, "id")] = invoicePaymentEvidence(api, cfg, m)
				invoices[text(m, "id")] = m
			}
			if strings.HasPrefix(path, "checkout/sessions/") && text(m, "mode") == "payment" {
				amount, ok := number(m, "amount_total")
				proof["checkout:"+text(m, "id")] = ok && verifyIntentCollection(api, cfg, text(m, "payment_intent"), amount, text(m, "currency"), text(m, "customer"))
			}
		}
		return m, nil
	}
	ports.Lookup = func(id, p string) (map[string]any, error) {
		var out map[string]any
		e := s.tx(false, func(tx *sql.Tx) error { var e error; out, e = s.order(tx, id, p, cfg); return e })
		return out, e
	}
	ports.Settle = func(o map[string]any, args []any, kwargs map[string]any) (any, error) {
		if provider == "stripe" && len(args) > 0 {
			receipt, _ := args[0].(string)
			if !proof[receipt] {
				kwargs["auto"] = false
				kwargs["review_reason"] = "provider_payment_evidence"
			}
		}
		return s.settle(o, args, kwargs, cfg)
	}
	ports.SubscriptionUpdate = func(id string, o, sub map[string]any) error {
		for iid, invoice := range invoices {
			proof["invoice:"+iid] = proof["invoice:"+iid] && invoiceTermsMatch(invoice, o, sub, s.a.Now())
		}
		return s.subscription(id, o, sub, cfg)
	}
	// Lifecycle events are signature-authenticated by the existing protocol,
	// then handled below with fresh provider objects and explicit review state.
	// The historical protocol's order-only refund port lacks receipt/partial
	// information, so it must never perform a blind whole-order revocation.
	result, e := paymentprotocol.VerifyWebhook(provider, body, signature, protocolConfig(cfg), ports, float64(s.a.Now()))
	if e != nil {
		return "", safeError(e)
	}
	if provider == "stripe" {
		handled, r, e := s.lifecycle(body, cfg)
		if handled {
			return r, e
		}
	}
	r, _ := result.(string)
	if r == "" {
		return "", paymentError("Payment callback result is unavailable")
	}
	return r, nil
}

func (s *PersistentService) subscription(id string, original, sub map[string]any, cfg ProviderConfig) error {
	if _, e := paymentprotocol.SafeRef(id); e != nil {
		return safeError(e)
	}
	return s.tx(true, func(tx *sql.Tx) error {
		o, e := s.order(tx, text(original, "id"), "stripe", cfg)
		if e != nil {
			return e
		}
		if terminal(text(o, "state")) {
			return nil
		}
		old, e := row(tx, `SELECT * FROM central_payment_subscriptions WHERE id=?`, id)
		if e != nil {
			return e
		}
		customer := text(sub, "customer")
		if customer == "" || len(customer) > 200 || text(sub, "id") != id {
			return paymentError("Subscription binding mismatch")
		}
		if old != nil && (text(old, "order_id") != text(o, "id") || text(old, "owner_id") != text(o, "owner_id") || text(old, "customer_id") != customer) {
			return paymentError("Subscription binding mismatch")
		}
		state := text(sub, "status")
		switch state {
		case "active", "trialing", "past_due", "unpaid", "canceled", "incomplete", "incomplete_expired", "paused":
		default:
			return paymentError("Subscription binding mismatch")
		}
		cancel := 0
		if truth(sub["cancel_at_period_end"]) {
			cancel = 1
		}
		_, e = tx.Exec(`INSERT INTO central_payment_subscriptions(id,order_id,owner_id,customer_id,state,cancel_at_period_end,updated) VALUES(?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET state=excluded.state,cancel_at_period_end=excluded.cancel_at_period_end,updated=excluded.updated`, id, text(o, "id"), text(o, "owner_id"), customer, state, cancel, s.a.Now())
		if e != nil {
			return ErrStorage
		}
		return nil
	})
}

func (s *PersistentService) settle(original map[string]any, args []any, kwargs map[string]any, cfg ProviderConfig) (string, error) {
	if len(args) < 3 || len(args) > 4 {
		return "", paymentError("Payment amount/currency mismatch")
	}
	receiptID, rok := args[0].(string)
	amount, aok := integer(args[1])
	currency, cok := args[2].(string)
	period := int64(0)
	if len(args) == 4 {
		var ok bool
		period, ok = integer(args[3])
		if !ok {
			return "", paymentError("Invalid subscription period")
		}
	}
	if !rok || receiptID == "" || len(receiptID) > 240 || strings.ContainsAny(receiptID, "\r\n\x00") || !aok || !cok || amount <= 0 || amount > 10000000000 || len(currency) != 3 || currency[0] < 'a' || currency[0] > 'z' || currency[1] < 'a' || currency[1] > 'z' || currency[2] < 'a' || currency[2] > 'z' {
		return "", paymentError("Payment amount/currency mismatch")
	}
	status := ""
	var accrued Order
	e := s.tx(true, func(tx *sql.Tx) error {
		o, e := s.order(tx, text(original, "id"), text(original, "provider"), cfg)
		if e != nil {
			return e
		}
		want, ok := number(o, "amount")
		if !ok {
			return paymentError("Payment amount/currency mismatch")
		}
		termsMismatch := amount != want || currency != text(o, "currency")
		invalidPeriod := text(o, "kind") == "once" && period != 0 || text(o, "kind") == "subscription" && (period <= 0 || period > s.a.Now()+400*86400)
		old, e := row(tx, `SELECT * FROM central_payment_receipts WHERE provider=? AND receipt_id=?`, text(o, "provider"), receiptID)
		if e != nil {
			return e
		}
		if terminal(text(o, "state")) {
			if old != nil {
				if text(old, "order_id") != text(o, "id") || old["amount"] != amount || text(old, "currency") != currency || old["period_end"] != period || text(old, "context_hash") != text(o, "context_hash") {
					return paymentError("Receipt bound to another order")
				}
				status = text(o, "state")
				return nil
			}
			// A newly collected invoice can arrive after termination. Keep the
			// real payment visible without resurrecting the terminal entitlement.
			if _, e = tx.Exec(`INSERT INTO central_payment_receipts(provider,receipt_id,order_id,amount,currency,period_end,state,created,context_hash) VALUES(?,?,?,?,?,?,'paid_review',?,?)`, text(o, "provider"), receiptID, text(o, "id"), amount, currency, period, s.a.Now(), text(o, "context_hash")); e != nil {
				return ErrStorage
			}
			if e = s.review(tx, text(o, "id"), "payment_after_termination"); e != nil {
				return e
			}
			status = "paid_review"
			return s.audit(tx, "provider", "receipt.after_termination", text(o, "id"))
		}
		if old != nil {
			if text(old, "order_id") != text(o, "id") {
				return paymentError("Receipt bound to another order")
			}
			oldAmount, _ := number(old, "amount")
			oldPeriod, _ := number(old, "period_end")
			if text(old, "context_hash") != text(o, "context_hash") {
				return paymentError("Payment amount/currency mismatch")
			}
			if oldAmount != amount || oldPeriod != period || text(old, "currency") != currency || text(kwargs, "review_reason") != "" {
				if _, e = tx.Exec(`UPDATE central_payment_orders SET state='manual_review',updated=? WHERE id=?`, s.a.Now(), text(o, "id")); e != nil {
					return ErrStorage
				}
				if _, e = tx.Exec(`UPDATE central_payment_receipts SET state='paid_review' WHERE provider=? AND receipt_id=?`, text(o, "provider"), receiptID); e != nil {
					return ErrStorage
				}
				if e = s.review(tx, text(o, "id"), "payment_evidence_changed"); e != nil {
					return e
				}
				status = "manual_review"
				return s.audit(tx, "provider", "receipt.review", text(o, "id"))
			}
			if text(old, "state") != "verified" || text(o, "state") != "verified" {
				status = text(old, "state")
				return nil
			}
			fact, e := row(tx, `SELECT id FROM central_payment_facts WHERE receipt_provider=? AND receipt_id=?`, text(o, "provider"), receiptID)
			if e != nil {
				return e
			}
			if fact == nil {
				return paymentError("Verified payment fact is unavailable")
			}
			pending, e := s.tryDeliver(tx, text(fact, "id"))
			if e != nil {
				return e
			}
			status = "duplicate"
			if pending {
				status = "verified_pending"
			}
			return nil
		}
		extraReceipt := false
		if text(o, "kind") == "once" {
			existing, e := row(tx, `SELECT receipt_id FROM central_payment_receipts WHERE order_id=? LIMIT 1`, text(o, "id"))
			if e != nil {
				return e
			}
			extraReceipt = existing != nil
		}
		auto := true
		if v, ok := kwargs["auto"].(bool); ok {
			auto = v
		}
		reason := ""
		if !auto {
			reason = "subscription_not_active"
		}
		if text(kwargs, "review_reason") == "provider_payment_evidence" {
			reason = "provider_payment_evidence"
		}
		if requireBuyer(tx, text(o, "owner_id")) != nil {
			reason = "buyer_inactive"
		}
		if text(o, "state") == "manual_review" || text(o, "state") == "paid_review" || text(o, "state") == "refund_pending" {
			reason = "existing_manual_review"
		}
		if text(o, "kind") == "subscription" && period <= s.a.Now() {
			reason = "historical_invoice"
		}
		if extraReceipt {
			reason = "unexpected_additional_receipt"
		}
		if IsReservedProduct(text(o, "product_ref")) {
			reason = "reserved_tier_product_review"
		}
		if termsMismatch {
			reason = "payment_terms_mismatch"
		}
		if invalidPeriod {
			reason = "invalid_invoice_period"
		}
		state := "verified"
		if reason != "" {
			state = "paid_review"
		}
		if _, e = tx.Exec(`INSERT INTO central_payment_receipts(provider,receipt_id,order_id,amount,currency,period_end,state,created,context_hash) VALUES(?,?,?,?,?,?,?,?,?)`, text(o, "provider"), receiptID, text(o, "id"), amount, currency, period, state, s.a.Now(), text(o, "context_hash")); e != nil {
			return ErrStorage
		}
		if _, e = tx.Exec(`UPDATE central_payment_orders SET state=?,updated=? WHERE id=?`, state, s.a.Now(), text(o, "id")); e != nil {
			return ErrStorage
		}
		if reason != "" {
			if e = s.review(tx, text(o, "id"), reason); e != nil {
				return e
			}
			status = "paid_review"
			return s.audit(tx, "provider", "receipt.review", text(o, "id"))
		}
		factID, e := s.makeFact(tx, o, receiptID, amount, currency, period)
		if e != nil {
			return e
		}
		pending, e := s.tryDeliver(tx, factID)
		if e != nil {
			return e
		}
		status = "verified"
		if pending {
			status = "verified_pending"
		}
		if _, e = tx.Exec(`UPDATE central_payment_reviews SET state='closed',updated=? WHERE order_id=? AND reason='checkout_uncertain'`, s.a.Now(), text(o, "id")); e != nil {
			return ErrStorage
		}
		accrued = orderFrom(o)
		return s.audit(tx, "provider", "receipt.verified", text(o, "id"))
	})
	if e == nil && accrued.ID != "" && s.opts.Accrual != nil {
		_ = s.opts.Accrual.Accrue(accrued)
	}
	return status, e
}

func (s *PersistentService) makeFact(tx *sql.Tx, o map[string]any, receipt string, amount int64, currency string, period int64) (string, error) {
	r, e := row(tx, `SELECT order_id,amount,currency,period_end,state,created,context_hash FROM central_payment_receipts WHERE provider=? AND receipt_id=?`, text(o, "provider"), receipt)
	if e != nil {
		return "", e
	}
	created, ok := number(r, "created")
	if r == nil || text(r, "order_id") != text(o, "id") || r["amount"] != amount || text(r, "currency") != currency || r["period_end"] != period || text(r, "state") != "verified" || text(r, "context_hash") != text(o, "context_hash") || !ok || created < 0 || created > s.a.Now() {
		return "", paymentError("Verified receipt timestamp is unavailable")
	}
	factID, e := newID("fact_")
	if e != nil {
		return "", e
	}
	_, e = tx.Exec(`INSERT INTO central_payment_facts(id,owner_id,order_id,product_ref,receipt_provider,receipt_id,amount,currency,period_end,days,max_instances,created,context_hash) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)`, factID, text(o, "owner_id"), text(o, "id"), text(o, "product_ref"), text(o, "provider"), receipt, amount, currency, period, o["days"], o["max_instances"], created, text(o, "context_hash"))
	if e != nil {
		return "", ErrStorage
	}
	return factID, nil
}

// tryDeliver is the only projection/ACK composition. Failed projection writes
// are rolled back, while the already verified receipt/fact remain an outbox.
func (s *PersistentService) tryDeliver(tx *sql.Tx, factID string) (bool, error) {
	ack, e := row(tx, `SELECT license_id FROM central_payment_deliveries WHERE fact_id=?`, factID)
	if e != nil {
		return false, e
	}
	if _, e = tx.Exec(`SAVEPOINT software_license_delivery`); e != nil {
		return false, ErrStorage
	}
	projection, e := s.opts.Projector.ProjectInTx(tx, factID)
	if e == nil && (projection.Status != "accepted" && projection.Status != "duplicate" || projection.LicenseID == "") {
		e = paymentError("License projection not acknowledged")
	}
	if e == nil && ack != nil && text(ack, "license_id") != projection.LicenseID {
		e = paymentError("License projection not acknowledged")
	}
	if e == nil && ack == nil {
		_, e = tx.Exec(`INSERT INTO central_payment_deliveries(fact_id,license_id,delivered) VALUES(?,?,?)`, factID, projection.LicenseID, s.a.Now())
	}
	if e != nil {
		if _, er := tx.Exec(`ROLLBACK TO software_license_delivery`); er != nil {
			return false, ErrStorage
		}
		if _, er := tx.Exec(`RELEASE software_license_delivery`); er != nil {
			return false, ErrStorage
		}
		return true, nil
	}
	if _, e = tx.Exec(`RELEASE software_license_delivery`); e != nil {
		return false, ErrStorage
	}
	return false, nil
}

// Deliver retries only verified, currently eligible outbox rows. Ineligible
// purchases remain visible for management review rather than granting access.
func (s *PersistentService) Deliver(limit int) (int, error) {
	if limit < 1 || limit > 100 {
		return 0, paymentError("Invalid delivery batch")
	}
	count := 0
	failed := false
	for i := 0; i < limit; i++ {
		found := false
		pending := false
		e := s.tx(true, func(tx *sql.Tx) error {
			f, e := row(tx, `SELECT f.id,f.order_id FROM central_payment_facts f JOIN central_payment_orders o ON o.id=f.order_id JOIN central_payment_receipts r ON r.provider=f.receipt_provider AND r.receipt_id=f.receipt_id JOIN accounts a ON a.id=f.owner_id LEFT JOIN central_payment_deliveries d ON d.fact_id=f.id WHERE d.fact_id IS NULL AND o.state='verified' AND r.state='verified' AND a.role='buyer' AND a.verified=1 AND a.disabled=0 AND o.product_ref<>? AND NOT EXISTS(SELECT 1 FROM central_payment_reviews v WHERE v.order_id=f.order_id AND v.state='open' AND v.reason='license_delivery_pending' AND v.updated>?) ORDER BY f.created,f.id LIMIT 1`, reservedTierProduct, s.a.Now()-60)
			if e != nil {
				return e
			}
			if f == nil {
				return nil
			}
			found = true
			pending, e = s.tryDeliver(tx, text(f, "id"))
			if e != nil {
				return e
			}
			if pending {
				return s.review(tx, text(f, "order_id"), "license_delivery_pending")
			}
			_, e = tx.Exec(`UPDATE central_payment_reviews SET state='closed',updated=? WHERE order_id=? AND reason='license_delivery_pending'`, s.a.Now(), text(f, "order_id"))
			if e != nil {
				return ErrStorage
			}
			return nil
		})
		if e != nil {
			return count, e
		}
		if !found {
			break
		}
		if pending {
			failed = true
			continue
		}
		count++
	}
	if failed {
		return count, paymentError("License projection not acknowledged")
	}
	return count, nil
}

func (s *PersistentService) DeliverPending(projector Projector, limit int) (int, error) {
	// A nil legacy argument selects only the constructor-bound, same-database
	// transactional projector; it never creates a no-transaction fallback.
	if projector == nil {
		return s.Deliver(limit)
	}
	p, ok := any(projector).(TxProjector)
	if !ok || p.Database() != s.a.DB() {
		return 0, paymentError("License account adapter mismatch")
	}
	return s.Deliver(limit)
}

var _ Service = (*PersistentService)(nil)
