package paymentsvc

import (
	"database/sql"

	"openwises/platform/internal/paymentprotocol"
)

// Refunds are explicit, full one-time software refunds. Subscription/proration,
// NOWPayments external wallet sends and ambiguous chargebacks require review;
// this engine does not invent new transfer or refund policy for them.
func (s *PersistentService) RequestRefund(actor, orderID, receiptID string, expectedAmount int64, expectedCurrency string, confirmed bool) (string, error) {
	if e := s.admin(actor); e != nil {
		return "", e
	}
	if !confirmed {
		return "", paymentError("Confirm the current full refund")
	}
	o, cfg, e := s.loadOrder(orderID)
	if e != nil {
		return "", e
	}
	if text(o, "provider") != "stripe" || text(o, "kind") != "once" {
		return "", paymentError("This payment requires manual refund review")
	}
	if !s.testAllowed(cfg) {
		return "", paymentError("Test refunds are restricted to isolated transport tests")
	}
	if terminal(text(o, "state")) {
		return text(o, "state"), nil
	}
	var prior map[string]any
	e = s.tx(true, func(tx *sql.Tx) error {
		var e error
		prior, e = row(tx, `SELECT id,state FROM central_payment_refund_attempts WHERE order_id=? AND receipt_id=?`, orderID, receiptID)
		return e
	})
	if e != nil {
		return "", e
	}
	if prior != nil {
		return text(prior, "state"), nil
	}
	fresh, e := s.freshPayment(o, cfg, "")
	if e != nil {
		return "", e
	}
	if !fresh.Paid || fresh.ReceiptID != receiptID || fresh.Amount != expectedAmount || fresh.Currency != expectedCurrency || fresh.Amount != o["amount"] || fresh.Currency != text(o, "currency") {
		return "", paymentError("Refund amount/currency mismatch")
	}
	pi, e := s.refundSource(o, cfg, fresh)
	if e != nil {
		return "", e
	}
	attemptID, e := newID("refund_")
	if e != nil {
		return "", e
	}
	reserved := false
	e = s.tx(true, func(tx *sql.Tx) error {
		current, e := s.order(tx, orderID, "stripe", cfg)
		if e != nil {
			return e
		}
		if terminal(text(current, "state")) {
			return paymentError("Terminated order cannot issue another refund")
		}
		r, e := row(tx, `SELECT * FROM central_payment_receipts WHERE provider='stripe' AND receipt_id=? AND order_id=?`, receiptID, orderID)
		if e != nil {
			return e
		}
		if r == nil || r["amount"] != expectedAmount || text(r, "currency") != expectedCurrency || text(r, "context_hash") != text(current, "context_hash") || (text(r, "state") != "verified" && text(r, "state") != "paid_review") {
			return paymentError("Refund amount/currency mismatch")
		}
		old, e := row(tx, `SELECT id,state FROM central_payment_refund_attempts WHERE order_id=? AND receipt_id=?`, orderID, receiptID)
		if e != nil {
			return e
		}
		if old != nil {
			prior = old
			return nil
		}
		if _, e = tx.Exec(`INSERT INTO central_payment_refund_attempts(id,order_id,receipt_id,amount,currency,state,provider_ref,created,updated) VALUES(?,?,?,?,?,'prepared','',?,?)`, attemptID, orderID, receiptID, expectedAmount, expectedCurrency, s.a.Now(), s.a.Now()); e != nil {
			return ErrStorage
		}
		if _, e = tx.Exec(`UPDATE central_payment_orders SET state='refund_pending',updated=? WHERE id=?`, s.a.Now(), orderID); e != nil {
			return ErrStorage
		}
		if e = s.review(tx, orderID, "refund_pending"); e != nil {
			return e
		}
		if e = s.audit(tx, actor, "refund.intent", attemptID); e != nil {
			return e
		}
		reserved = true
		return nil
	})
	if e != nil {
		return "", e
	}
	if !reserved {
		return text(prior, "state"), nil
	}
	// Exactly one outbound request follows the durable intent. No request
	// error, timeout, stale page or repeated click causes a second POST.
	result, e := s.api(cfg)("stripe", "POST", "refunds", map[string]any{"payment_intent": pi, "amount": expectedAmount, "metadata[software_refund]": attemptID, "metadata[local_order]": orderID}, "software-refund-"+attemptID)
	if e != nil {
		_ = s.markRefundUnknown(attemptID)
		return "uncertain", nil
	}
	return s.refundResult(actor, attemptID, pi, result, cfg)
}

func (s *PersistentService) refundSource(o map[string]any, cfg ProviderConfig, f freshPayment) (string, error) {
	pi, e := paymentprotocol.SafeRef(f.PaymentIntent)
	if e != nil {
		return "", paymentError("Fresh refund payment evidence is required")
	}
	api := s.api(cfg)
	intent, e := api("stripe", "GET", "payment_intents/"+pi, nil, "")
	if e != nil {
		return "", paymentError("Refund preflight is unconfirmed")
	}
	live, lok := intent["livemode"].(bool)
	amount, aok := number(intent, "amount")
	received, receivedOK := number(intent, "amount_received")
	if !lok || live == cfg.Test || text(intent, "id") != pi || text(intent, "status") != "succeeded" || !aok || amount != f.Amount || !receivedOK || received != amount || text(intent, "currency") != f.Currency || f.Customer != "" && text(intent, "customer") != f.Customer {
		return "", paymentError("Refund payment binding mismatch")
	}
	chargeID, e := paymentprotocol.SafeRef(intent["latest_charge"])
	if e != nil {
		return "", paymentError("Fresh refund charge evidence is required")
	}
	charge, e := api("stripe", "GET", "charges/"+chargeID, nil, "")
	if e != nil {
		return "", paymentError("Refund preflight is unconfirmed")
	}
	clive, cok := charge["livemode"].(bool)
	charged, chok := number(charge, "amount")
	captured, capturedOK := number(charge, "amount_captured")
	refunded, rok := number(charge, "amount_refunded")
	if !cok || clive == cfg.Test || text(charge, "id") != chargeID || text(charge, "payment_intent") != pi || !chok || charged != f.Amount || !capturedOK || captured != charged || f.Customer != "" && text(charge, "customer") != f.Customer || text(charge, "currency") != f.Currency || !rok || refunded != 0 || truth(charge["disputed"]) || !truth(charge["paid"]) {
		return "", paymentError("Previously refunded or disputed payment requires review")
	}
	return pi, nil
}

func (s *PersistentService) markRefundUnknown(id string) error {
	return s.tx(true, func(tx *sql.Tx) error {
		_, e := tx.Exec(`UPDATE central_payment_refund_attempts SET state='uncertain',updated=? WHERE id=? AND state='prepared'`, s.a.Now(), id)
		if e != nil {
			return ErrStorage
		}
		return nil
	})
}

func (s *PersistentService) refundResult(actor, attemptID, pi string, result map[string]any, cfg ProviderConfig) (string, error) {
	id, e := paymentprotocol.SafeRef(result["id"])
	if e != nil {
		_ = s.markRefundUnknown(attemptID)
		return "uncertain", nil
	}
	status := ""
	e = s.tx(true, func(tx *sql.Tx) error {
		a, e := row(tx, `SELECT * FROM central_payment_refund_attempts WHERE id=?`, attemptID)
		if e != nil {
			return e
		}
		if a == nil {
			return paymentError("Refund attempt unavailable")
		}
		o, e := s.order(tx, text(a, "order_id"), "stripe", cfg)
		if e != nil {
			return e
		}
		amount, ok := number(result, "amount")
		if !ok || amount != a["amount"] || text(result, "currency") != text(a, "currency") || text(result, "payment_intent") != pi || text(object(result["metadata"]), "software_refund") != attemptID || text(object(result["metadata"]), "local_order") != text(a, "order_id") {
			return paymentError("Refund result binding mismatch")
		}
		if old := text(a, "provider_ref"); old != "" && old != id {
			return paymentError("Refund result binding mismatch")
		}
		state := text(result, "status")
		switch state {
		case "succeeded":
			status = "succeeded"
		case "pending", "requires_action":
			status = "processing"
		case "failed", "canceled":
			status = state
		default:
			status = "uncertain"
		}
		if text(a, "state") == "succeeded" && status != "succeeded" {
			return paymentError("Final refund cannot be downgraded")
		}
		if _, e = tx.Exec(`UPDATE central_payment_refund_attempts SET state=?,provider_ref=?,updated=? WHERE id=?`, status, id, s.a.Now(), attemptID); e != nil {
			return ErrStorage
		}
		if status == "succeeded" {
			if text(o, "kind") != "once" {
				return paymentError("Subscription refund requires review")
			}
			// A concurrently revoked/lost-dispute order stays terminal, while
			// the real provider refund still obtains its durable financial ACK.
			if !terminal(text(o, "state")) {
				if _, e = tx.Exec(`UPDATE central_payment_orders SET state='refunded',updated=? WHERE id=?`, s.a.Now(), text(o, "id")); e != nil {
					return ErrStorage
				}
			}
			if _, e = tx.Exec(`UPDATE central_payment_receipts SET state='refunded' WHERE provider='stripe' AND receipt_id=? AND order_id=?`, text(a, "receipt_id"), text(o, "id")); e != nil {
				return ErrStorage
			}
			if !IsReservedOrder(text(o, "id"), text(o, "owner_id"), text(o, "product_ref")) {
				if _, e = s.opts.Projector.RevokeOrderInTx(tx, text(o, "id"), "refunded"); e != nil {
					return paymentError("License revocation could not be acknowledged")
				}
			}
			if e = s.terminalAccounting(tx, text(o, "id"), "refunded"); e != nil {
				return e
			}
			if _, e = tx.Exec(`UPDATE central_payment_reviews SET state='closed',updated=? WHERE order_id=?`, s.a.Now(), text(o, "id")); e != nil {
				return ErrStorage
			}
		} else if e = s.review(tx, text(o, "id"), "refund_"+status); e != nil {
			return e
		}
		return s.audit(tx, actor, "refund."+status, attemptID)
	})
	return status, e
}

// ReconcileRefund never resubmits. A lost POST response is recovered only by
// fixed-origin GET and the persisted attempt's exact provider metadata.
func (s *PersistentService) ReconcileRefund(actor, attemptID string) (string, error) {
	if e := s.admin(actor); e != nil {
		return "", e
	}
	if !idPattern.MatchString(attemptID) {
		return "", paymentError("Refund attempt unavailable")
	}
	var a map[string]any
	e := s.tx(true, func(tx *sql.Tx) error {
		var e error
		a, e = row(tx, `SELECT * FROM central_payment_refund_attempts WHERE id=?`, attemptID)
		return e
	})
	if e != nil {
		return "", e
	}
	if a == nil {
		return "", paymentError("Refund attempt unavailable")
	}
	if text(a, "state") == "succeeded" {
		return "succeeded", nil
	}
	o, cfg, e := s.loadOrder(text(a, "order_id"))
	if e != nil {
		return "", e
	}
	f, e := s.freshPayment(o, cfg, "")
	if e != nil {
		return "", e
	}
	if f.ReceiptID != text(a, "receipt_id") || f.Amount != a["amount"] || f.Currency != text(a, "currency") {
		return "", paymentError("Refund payment binding mismatch")
	}
	pi, e := paymentprotocol.SafeRef(f.PaymentIntent)
	if e != nil {
		return "", safeError(e)
	}
	api := s.api(cfg)
	var result map[string]any
	if ref := text(a, "provider_ref"); ref != "" {
		id, e := paymentprotocol.SafeRef(ref)
		if e != nil {
			return "", safeError(e)
		}
		result, e = api("stripe", "GET", "refunds/"+id, nil, "")
		if e != nil {
			return "uncertain", nil
		}
	} else {
		list, e := api("stripe", "GET", "refunds?payment_intent="+pi+"&limit=100", nil, "")
		if e != nil {
			return "uncertain", nil
		}
		data, ok := list["data"].([]any)
		if !ok || len(data) > 100 || truth(list["has_more"]) {
			return "uncertain", nil
		}
		for _, v := range data {
			m := object(v)
			if text(object(m["metadata"]), "software_refund") == attemptID {
				if result != nil {
					return "", paymentError("Refund reconciliation is not unique")
				}
				result = m
			}
		}
		if result == nil {
			return "uncertain", nil
		}
	}
	return s.refundResult(actor, attemptID, pi, result, cfg)
}
