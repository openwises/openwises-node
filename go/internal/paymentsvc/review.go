package paymentsvc

import (
	"database/sql"
	"encoding/json"
	"math/big"
	"strings"

	"openwises/platform/internal/paymentprotocol"
)

type freshPayment struct {
	ReceiptID           string
	Amount, PeriodEnd   int64
	Currency            string
	Paid, Expired, Auto bool
	Ref, PaymentIntent  string
	Customer            string
	Subscription        map[string]any
}

func decimalMinor(v any) (int64, bool) {
	var raw string
	switch x := v.(type) {
	case string:
		raw = x
	case json.Number:
		raw = string(x)
	case int64:
		raw = big.NewInt(x).String()
	default:
		return 0, false
	}
	r, ok := new(big.Rat).SetString(raw)
	if !ok {
		return 0, false
	}
	r.Mul(r, big.NewRat(100, 1))
	if !r.IsInt() || !r.Num().IsInt64() {
		return 0, false
	}
	return r.Num().Int64(), true
}
func invoiceSubscription(m map[string]any) string {
	if s := text(m, "subscription"); s != "" {
		return s
	}
	return text(object(object(m["parent"])["subscription_details"]), "subscription")
}

func (s *PersistentService) freshPayment(o map[string]any, cfg ProviderConfig, supplied string) (freshPayment, error) {
	f := freshPayment{}
	api := s.api(cfg)
	p := text(o, "provider")
	if p == "nowpayments" {
		ref := strings.TrimPrefix(supplied, "payment:")
		id, e := paymentprotocol.SafeRef(ref)
		if e != nil {
			return f, paymentError("A provider payment reference is required")
		}
		m, e := api(p, "GET", "payment/"+id, nil, "")
		if e != nil {
			return f, paymentError("Payment reconciliation unconfirmed")
		}
		paymentID, _ := paymentprotocol.SafeRef(m["payment_id"])
		invoiceID, _ := paymentprotocol.SafeRef(m["invoice_id"])
		amount, ok := decimalMinor(m["price_amount"])
		if paymentID != id || invoiceID == "" || text(m, "order_id") != text(o, "id") || !ok || amount != o["amount"] || strings.ToLower(text(m, "price_currency")) != text(o, "currency") {
			return f, paymentError("Payment reconciliation binding mismatch")
		}
		if old := text(o, "provider_ref"); old != "" && old != invoiceID {
			return f, paymentError("Invoice mismatch")
		}
		f = freshPayment{ReceiptID: "payment:" + id, Amount: amount, Currency: text(o, "currency"), Paid: text(m, "payment_status") == "finished", Auto: true, Ref: invoiceID}
		return f, nil
	}
	ref := text(o, "provider_ref")
	if ref == "" {
		ref = supplied
	}
	id, e := paymentprotocol.SafeRef(ref)
	if e != nil {
		return f, paymentError("A provider checkout reference is required")
	}
	m, e := api("stripe", "GET", "checkout/sessions/"+id, nil, "")
	if e != nil {
		return f, paymentError("Checkout reconciliation unconfirmed")
	}
	live, ok := m["livemode"].(bool)
	if !ok || live == cfg.Test || text(m, "id") != id || text(m, "client_reference_id") != text(o, "id") {
		return f, paymentError("Checkout reconciliation binding mismatch")
	}
	f.Ref = id
	f.Customer = text(m, "customer")
	f.Auto = true
	f.Expired = text(m, "status") == "expired" && text(m, "payment_status") == "unpaid"
	if text(o, "kind") == "once" {
		amount, ok := number(m, "amount_total")
		if !ok || amount != o["amount"] || text(m, "currency") != text(o, "currency") || text(m, "mode") != "payment" {
			return f, paymentError("Payment amount/currency mismatch")
		}
		f.ReceiptID = "checkout:" + id
		f.Amount = amount
		f.Currency = text(o, "currency")
		f.Paid = text(m, "payment_status") == "paid"
		f.PaymentIntent = text(m, "payment_intent")
		f.Auto = verifyIntentCollection(api, cfg, f.PaymentIntent, amount, f.Currency, text(m, "customer"))
		return f, nil
	}
	if text(o, "kind") != "subscription" || text(m, "mode") != "subscription" {
		return f, paymentError("Subscription order mismatch")
	}
	sid, e := paymentprotocol.SafeRef(m["subscription"])
	if e != nil {
		return f, safeError(e)
	}
	sub, e := api("stripe", "GET", "subscriptions/"+sid, nil, "")
	if e != nil {
		return f, paymentError("Subscription reconciliation unconfirmed")
	}
	if text(sub, "id") != sid || text(object(sub["metadata"]), "local_order") != text(o, "id") || text(sub, "customer") == "" || text(sub, "customer") != text(m, "customer") {
		return f, paymentError("Subscription binding mismatch")
	}
	items, _ := object(sub["items"])["data"].([]any)
	if len(items) != 1 {
		return f, paymentError("Unsupported subscription items")
	}
	item := object(items[0])
	quantity, ok := number(item, "quantity")
	if !ok || quantity != 1 {
		return f, paymentError("Unsupported subscription items")
	}
	price := object(item["price"])
	rec := object(price["recurring"])
	amount, aok := number(price, "unit_amount")
	count, cok := number(rec, "interval_count")
	if !aok || !cok || amount != o["amount"] || text(price, "currency") != text(o, "currency") || text(rec, "interval") != text(o, "interval") || count != o["interval_count"] {
		return f, paymentError("Subscription price mismatch")
	}
	iid, e := paymentprotocol.SafeRef(sub["latest_invoice"])
	if e != nil {
		return f, paymentError("A verified subscription invoice is required")
	}
	inv, e := api("stripe", "GET", "invoices/"+iid, nil, "")
	if e != nil {
		return f, paymentError("Invoice reconciliation unconfirmed")
	}
	paid, pok := number(inv, "amount_paid")
	if text(inv, "id") != iid || invoiceSubscription(inv) != sid || text(inv, "customer") != text(sub, "customer") || !pok || paid != o["amount"] || text(inv, "currency") != text(o, "currency") {
		return f, paymentError("Invoice reconciliation binding mismatch")
	}
	end := int64(0)
	lines, _ := object(inv["lines"])["data"].([]any)
	if len(lines) > 100 {
		return f, paymentError("Unsupported subscription items")
	}
	if len(lines) == 0 {
		end, _ = number(inv, "period_end")
	} else {
		for _, line := range lines {
			n, ok := number(object(object(line)["period"]), "end")
			if !ok {
				return f, paymentError("Invalid subscription period")
			}
			if n > end {
				end = n
			}
		}
	}
	if end <= 0 || end > s.a.Now()+400*86400 {
		return f, paymentError("Invalid subscription period")
	}
	f.ReceiptID = "invoice:" + iid
	f.Amount = paid
	f.Currency = text(o, "currency")
	f.PeriodEnd = end
	f.Paid = text(inv, "status") == "paid"
	pi, verified := invoicePaymentEvidence(api, cfg, inv)
	f.Auto = text(sub, "status") == "active" && verified && invoiceTermsMatch(inv, o, sub, s.a.Now())
	f.Subscription = sub
	f.PaymentIntent = pi
	return f, nil
}

func (s *PersistentService) loadOrder(id string) (map[string]any, ProviderConfig, error) {
	var out map[string]any
	var cfg ProviderConfig
	e := s.tx(true, func(tx *sql.Tx) error {
		raw, e := row(tx, `SELECT provider FROM central_payment_orders WHERE id=?`, id)
		if e != nil {
			return e
		}
		if raw == nil {
			return paymentError("Unknown order")
		}
		cfg, e = s.config(tx, text(raw, "provider"))
		if e != nil {
			return e
		}
		out, e = s.order(tx, id, text(raw, "provider"), cfg)
		return e
	})
	return out, cfg, e
}

// ReconcileOrder performs GETs only. For NOWPayments supplied must select the
// payment ID; an invoice URL or a success redirect is never proof of collection.
func (s *PersistentService) ReconcileOrder(actor, orderID, providerRef string) (string, error) {
	if e := s.admin(actor); e != nil {
		return "", e
	}
	o, cfg, e := s.loadOrder(orderID)
	if e != nil {
		return "", e
	}
	f, e := s.freshPayment(o, cfg, providerRef)
	if e != nil {
		return "", e
	}
	e = s.tx(true, func(tx *sql.Tx) error {
		current, e := s.order(tx, orderID, text(o, "provider"), cfg)
		if e != nil {
			return e
		}
		old := text(current, "provider_ref")
		if old != "" && old != f.Ref {
			return paymentError("Checkout binding mismatch")
		}
		if old == "" {
			if terminal(text(current, "state")) {
				return paymentError("Terminated order cannot change payment binding")
			}
			if _, e = tx.Exec(`UPDATE central_payment_orders SET provider_ref=?,state='checkout',updated=? WHERE id=? AND provider_ref='' AND state IN ('creating','checkout','uncertain')`, f.Ref, s.a.Now(), orderID); e != nil {
				return ErrStorage
			}
			current["provider_ref"] = f.Ref
		}
		o = current
		return s.audit(tx, actor, "order.reconcile", orderID)
	})
	if e != nil {
		return "", e
	}
	if !f.Paid {
		if f.Expired {
			return "expired_unpaid", nil
		}
		return "pending", nil
	}
	if f.Subscription != nil {
		if e = s.subscription(text(f.Subscription, "id"), o, f.Subscription, cfg); e != nil {
			return "", e
		}
	}
	args := []any{f.ReceiptID, f.Amount, f.Currency}
	if f.PeriodEnd != 0 {
		args = append(args, f.PeriodEnd)
	}
	return s.settle(o, args, map[string]any{"auto": f.Auto}, cfg)
}

// verifyRetainedPayment establishes fresh full/partial collection after an
// explicit operator decision. A full refund or unresolved dispute cannot be
// converted into a live license by approving a stale checkout page.
func (s *PersistentService) verifyRetainedPayment(o map[string]any, cfg ProviderConfig, f freshPayment, evidenceRef string) error {
	if !f.Paid || f.Subscription != nil && text(f.Subscription, "status") != "active" || f.PeriodEnd != 0 && f.PeriodEnd <= s.a.Now() {
		return paymentError("A current verified payment is required")
	}
	if text(o, "provider") == "nowpayments" {
		return nil
	}
	pi, e := paymentprotocol.SafeRef(f.PaymentIntent)
	if e != nil {
		return paymentError("Fresh payment evidence is required")
	}
	api := s.api(cfg)
	intent, e := api("stripe", "GET", "payment_intents/"+pi, nil, "")
	if e != nil {
		return paymentError("Fresh payment evidence is unavailable")
	}
	live, ok := intent["livemode"].(bool)
	amount, aok := number(intent, "amount")
	received, receivedOK := number(intent, "amount_received")
	if !ok || live == cfg.Test || text(intent, "id") != pi || text(intent, "status") != "succeeded" || !aok || amount != o["amount"] || !receivedOK || received != amount || text(intent, "currency") != text(o, "currency") || f.Customer != "" && text(intent, "customer") != f.Customer {
		return paymentError("Fresh payment evidence differs from the order")
	}
	chargeID, e := paymentprotocol.SafeRef(intent["latest_charge"])
	if e != nil {
		return paymentError("Fresh charge evidence is required")
	}
	charge, e := api("stripe", "GET", "charges/"+chargeID, nil, "")
	if e != nil {
		return paymentError("Fresh charge evidence is unavailable")
	}
	clive, cok := charge["livemode"].(bool)
	charged, chok := number(charge, "amount")
	captured, capturedOK := number(charge, "amount_captured")
	refunded, rok := number(charge, "amount_refunded")
	if !cok || clive == cfg.Test || text(charge, "id") != chargeID || text(charge, "payment_intent") != pi || !chok || charged != o["amount"] || !capturedOK || captured != charged || f.Customer != "" && text(charge, "customer") != f.Customer || text(charge, "currency") != text(o, "currency") || !rok || refunded < 0 || refunded >= charged || !truth(charge["paid"]) {
		return paymentError("Refunded or unverified payment requires review")
	}
	if truth(charge["disputed"]) {
		id, e := paymentprotocol.SafeRef(evidenceRef)
		if e != nil {
			return paymentError("Fresh dispute evidence is required")
		}
		d, e := api("stripe", "GET", "disputes/"+id, nil, "")
		if e != nil {
			return paymentError("Fresh dispute evidence is unavailable")
		}
		dlive, dok := d["livemode"].(bool)
		if !dok || dlive == cfg.Test || text(d, "id") != id || text(d, "charge") != chargeID || text(d, "status") != "won" {
			return paymentError("Unresolved dispute cannot release a license")
		}
	}
	return nil
}

func (s *PersistentService) ReviewOrder(actor string, in ReviewInput) (string, error) {
	if e := s.admin(actor); e != nil {
		return "", e
	}
	if !in.Confirmed || in.ExpectedToken == "" {
		return "", paymentError("Confirm the current payment review")
	}
	if in.Decision != "release" && in.Decision != "revoke" && in.Decision != "close_unpaid" {
		return "", paymentError("Invalid payment review decision")
	}
	var fresh freshPayment
	var cfg ProviderConfig
	var original map[string]any
	if in.Decision != "revoke" {
		var e error
		original, cfg, e = s.loadOrder(in.OrderID)
		if e != nil {
			return "", e
		}
		if in.Decision == "release" && IsReservedProduct(text(original, "product_ref")) {
			return "", paymentError("Platform tier rights use the existing tier subscription")
		}
		if terminal(text(original, "state")) {
			return "", paymentError("Terminated order cannot be released")
		}
		fresh, e = s.freshPayment(original, cfg, in.ProviderReference)
		if e != nil {
			return "", e
		}
		if in.Decision == "release" {
			if e = s.verifyRetainedPayment(original, cfg, fresh, in.EvidenceReference); e != nil {
				return "", e
			}
		} else if !fresh.Expired || fresh.Paid {
			return "", paymentError("Provider has not confirmed an expired unpaid checkout")
		}
	}
	status := ""
	e := s.tx(true, func(tx *sql.Tx) error {
		o, e := row(tx, `SELECT * FROM central_payment_orders WHERE id=?`, in.OrderID)
		if e != nil {
			return e
		}
		if o == nil {
			return paymentError("Unknown order")
		}
		if IsReservedOrder(text(o, "id"), text(o, "owner_id"), text(o, "product_ref")) {
			return paymentError("Platform tier rights use the existing tier subscription")
		}
		review, e := row(tx, `SELECT * FROM central_payment_reviews WHERE order_id=?`, in.OrderID)
		if e != nil {
			return e
		}
		token, e := s.reviewToken(tx, in.OrderID)
		if e != nil {
			return e
		}
		updated, _ := number(o, "updated")
		if text(o, "state") != in.ExpectedState || updated != in.ExpectedUpdated || text(review, "reason") != in.ExpectedReason || token != in.ExpectedToken {
			return paymentError("Payment review changed; reload before deciding")
		}
		if in.Decision == "revoke" {
			if terminal(text(o, "state")) {
				status = text(o, "state")
				return nil
			}
			if _, e = tx.Exec(`UPDATE central_payment_orders SET state='canceled_admin',updated=? WHERE id=?`, s.a.Now(), in.OrderID); e != nil {
				return ErrStorage
			}
			if _, e = s.opts.Projector.RevokeOrderInTx(tx, in.OrderID, "canceled_admin"); e != nil {
				return paymentError("License revocation could not be acknowledged")
			}
			if e = s.terminalAccounting(tx, in.OrderID, "canceled_admin"); e != nil {
				return e
			}
			status = "canceled_admin"
		} else {
			if terminal(text(o, "state")) {
				return paymentError("Terminated order cannot be released")
			}
			current, e := s.order(tx, in.OrderID, text(original, "provider"), cfg)
			if e != nil {
				return e
			}
			if text(current, "provider_ref") != "" && text(current, "provider_ref") != fresh.Ref {
				return paymentError("Checkout binding mismatch")
			}
			if in.Decision == "close_unpaid" {
				if _, e = tx.Exec(`UPDATE central_payment_orders SET state='canceled',updated=? WHERE id=?`, s.a.Now(), in.OrderID); e != nil {
					return ErrStorage
				}
				if e = s.terminalAccounting(tx, in.OrderID, "canceled"); e != nil {
					return e
				}
				status = "canceled"
			} else {
				if e = requireBuyer(tx, text(o, "owner_id")); e != nil {
					return e
				}
				r, e := row(tx, `SELECT * FROM central_payment_receipts WHERE provider=? AND receipt_id=? AND order_id=?`, text(o, "provider"), fresh.ReceiptID, in.OrderID)
				if e != nil {
					return e
				}
				if r == nil || r["amount"] != fresh.Amount || text(r, "currency") != fresh.Currency || r["period_end"] != fresh.PeriodEnd || text(r, "context_hash") != text(o, "context_hash") {
					return paymentError("Verified receipt is required before release")
				}
				if text(r, "state") == "refunded" || text(r, "state") == "disputed_lost" {
					return paymentError("Terminated receipt cannot be released")
				}
				if _, e = tx.Exec(`UPDATE central_payment_receipts SET state='verified' WHERE provider=? AND receipt_id=?`, text(o, "provider"), fresh.ReceiptID); e != nil {
					return ErrStorage
				}
				if _, e = tx.Exec(`UPDATE central_payment_orders SET state='verified',updated=? WHERE id=?`, s.a.Now(), in.OrderID); e != nil {
					return ErrStorage
				}
				fact, e := row(tx, `SELECT id FROM central_payment_facts WHERE receipt_provider=? AND receipt_id=?`, text(o, "provider"), fresh.ReceiptID)
				if e != nil {
					return e
				}
				factID := text(fact, "id")
				if factID == "" {
					factID, e = s.makeFact(tx, o, fresh.ReceiptID, fresh.Amount, fresh.Currency, fresh.PeriodEnd)
					if e != nil {
						return e
					}
				}
				pending, e := s.tryDeliver(tx, factID)
				if e != nil {
					return e
				}
				status = "verified"
				if pending {
					status = "verified_pending"
				}
			}
		}
		if _, e = tx.Exec(`UPDATE central_payment_reviews SET state='closed',updated=? WHERE order_id=?`, s.a.Now(), in.OrderID); e != nil {
			return ErrStorage
		}
		return s.audit(tx, actor, "review."+in.Decision, in.OrderID)
	})
	return status, e
}
