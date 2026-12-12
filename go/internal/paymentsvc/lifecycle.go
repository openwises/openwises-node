package paymentsvc

import (
	"database/sql"
	"encoding/json"
	"strings"

	"openwises/platform/internal/paymentprotocol"
)

// lifecycle runs only AFTER VerifyWebhook authenticated the exact body and
// merchant/environment. Fresh GETs, rather than signed historical event fields,
// determine the current refund/dispute state. No provider mutation occurs here.
func (s *PersistentService) lifecycle(body []byte, cfg ProviderConfig) (bool, string, error) {
	var event map[string]any
	if json.Unmarshal(body, &event) != nil {
		return true, "", paymentError("Invalid callback JSON")
	}
	kind := text(event, "type")
	if kind != "charge.refunded" && !strings.HasPrefix(kind, "charge.dispute.") {
		return false, "", nil
	}
	obj := object(object(event["data"])["object"])
	api := s.api(cfg)
	var charge, dispute map[string]any
	var reason string
	if strings.HasPrefix(kind, "charge.dispute.") {
		id, e := paymentprotocol.SafeRef(obj["id"])
		if e != nil {
			return true, "", safeError(e)
		}
		dispute, e = api("stripe", "GET", "disputes/"+id, nil, "")
		if e != nil {
			return true, "", paymentError("Dispute reconciliation unconfirmed")
		}
		if text(dispute, "id") != id {
			return true, "", paymentError("Dispute binding mismatch")
		}
		dlive, ok := dispute["livemode"].(bool)
		if !ok || dlive == cfg.Test {
			return true, "", paymentError("Dispute environment mismatch")
		}
		chargeID, e := paymentprotocol.SafeRef(dispute["charge"])
		if e != nil {
			return true, "", safeError(e)
		}
		charge, e = api("stripe", "GET", "charges/"+chargeID, nil, "")
		if e != nil {
			return true, "", paymentError("Dispute reconciliation unconfirmed")
		}
		if text(charge, "id") != chargeID {
			return true, "", paymentError("Dispute binding mismatch")
		}
		switch text(dispute, "status") {
		case "lost":
			reason = "disputed_lost"
		case "won":
			reason = "dispute_won_review"
		case "warning_closed":
			reason = "dispute_won_review"
		default:
			reason = "dispute_open"
		}
	} else {
		id, e := paymentprotocol.SafeRef(obj["id"])
		if e != nil {
			return true, "", safeError(e)
		}
		var e2 error
		charge, e2 = api("stripe", "GET", "charges/"+id, nil, "")
		if e2 != nil {
			return true, "", paymentError("Refund reconciliation unconfirmed")
		}
		if text(charge, "id") != id {
			return true, "", paymentError("Refund binding mismatch")
		}
		amount, aok := number(charge, "amount")
		refunded, rok := number(charge, "amount_refunded")
		if !aok || !rok || amount <= 0 || refunded < 0 || refunded > amount {
			return true, "", paymentError("Refund amount/currency mismatch")
		}
		if refunded == 0 {
			return true, "ignored", nil
		}
		reason = "partial_refund"
		if refunded == amount {
			reason = "refund_status_review"
			if truth(charge["refunded"]) {
				reason = "refunded"
			}
		}
	}
	live, ok := charge["livemode"].(bool)
	if !ok || live == cfg.Test {
		return true, "", paymentError("Refund environment mismatch")
	}
	o, receipt, e := s.chargeOrder(charge, cfg)
	if e != nil {
		return true, "", e
	}
	amount, aok := number(charge, "amount")
	expected, eok := number(o, "amount")
	if !aok || !eok || amount != expected || text(charge, "currency") != text(o, "currency") {
		return true, "", paymentError("Refund amount/currency mismatch")
	}
	if reason == "disputed_lost" {
		disputed, ok := number(dispute, "amount")
		if !ok || disputed <= 0 || disputed != amount || text(dispute, "currency") != text(o, "currency") {
			reason = "partial_dispute_review"
		}
	}
	// A historical subscription invoice is not authority to revoke every later
	// paid period. Keep explicit human review instead of inventing proration or
	// canceling a recurring provider subscription from a webhook.
	if text(o, "kind") == "subscription" {
		if reason == "refunded" {
			reason = "subscription_refund_review"
		}
		if reason == "disputed_lost" {
			reason = "subscription_dispute_review"
		}
	}
	result, e := s.applyLifecycle(text(o, "id"), receipt, reason, cfg, "provider")
	return true, result, e
}

func (s *PersistentService) chargeOrder(charge map[string]any, cfg ProviderConfig) (map[string]any, string, error) {
	api := s.api(cfg)
	var session map[string]any
	receipt := ""
	invID := text(charge, "invoice")
	if invID == "" {
		pi, e := paymentprotocol.SafeRef(charge["payment_intent"])
		if e != nil {
			return nil, "", safeError(e)
		}
		list, e := api("stripe", "GET", "invoice_payments?payment[type]=payment_intent&payment[payment_intent]="+pi+"&status=paid&limit=100", nil, "")
		if e != nil {
			return nil, "", paymentError("Refund invoice relationship is unconfirmed")
		}
		data, ok := list["data"].([]any)
		if !ok || len(data) > 1 || truth(list["has_more"]) {
			return nil, "", paymentError("Refund invoice relationship is not unique")
		}
		if len(data) == 1 {
			link := object(data[0])
			pay := object(link["payment"])
			amount, aok := number(link, "amount_paid")
			chargeAmount, cok := number(charge, "amount")
			live, lok := link["livemode"].(bool)
			if !aok || !cok || amount != chargeAmount || !lok || live == cfg.Test || text(link, "status") != "paid" || text(pay, "type") != "payment_intent" || text(pay, "payment_intent") != pi {
				return nil, "", paymentError("Refund invoice relationship differs from the charge")
			}
			invID, e = paymentprotocol.SafeRef(link["invoice"])
			if e != nil {
				return nil, "", safeError(e)
			}
		}
	}
	if invID != "" {
		ref, e := paymentprotocol.SafeRef(invID)
		if e != nil {
			return nil, "", safeError(e)
		}
		inv, e := api("stripe", "GET", "invoices/"+ref, nil, "")
		if e != nil {
			return nil, "", paymentError("Refund invoice reconciliation unconfirmed")
		}
		if text(inv, "id") != invID {
			return nil, "", paymentError("Refund invoice binding mismatch")
		}
		sid := text(inv, "subscription")
		if sid == "" {
			sid = text(object(object(inv["parent"])["subscription_details"]), "subscription")
		}
		ref, e = paymentprotocol.SafeRef(sid)
		if e != nil {
			return nil, "", safeError(e)
		}
		sub, e := api("stripe", "GET", "subscriptions/"+ref, nil, "")
		if e != nil {
			return nil, "", paymentError("Refund subscription reconciliation unconfirmed")
		}
		if text(sub, "id") != sid || text(sub, "customer") != text(inv, "customer") {
			return nil, "", paymentError("Refund subscription binding mismatch")
		}
		orderID := text(object(sub["metadata"]), "local_order")
		var o map[string]any
		e = s.tx(false, func(tx *sql.Tx) error { var e error; o, e = s.order(tx, orderID, "stripe", cfg); return e })
		if e != nil {
			return nil, "", e
		}
		if text(o, "kind") != "subscription" {
			return nil, "", paymentError("Subscription order mismatch")
		}
		ref, e = paymentprotocol.SafeRef(o["provider_ref"])
		if e != nil {
			return nil, "", safeError(e)
		}
		session, e = api("stripe", "GET", "checkout/sessions/"+ref, nil, "")
		if e != nil {
			return nil, "", paymentError("Refund checkout reconciliation unconfirmed")
		}
		if text(session, "id") != text(o, "provider_ref") || text(session, "client_reference_id") != orderID || text(session, "subscription") != sid {
			return nil, "", paymentError("Subscription checkout binding mismatch")
		}
		invAmount, ok := number(inv, "amount_paid")
		want, _ := number(o, "amount")
		if !ok || invAmount != want || text(inv, "currency") != text(o, "currency") {
			return nil, "", paymentError("Refund amount/currency mismatch")
		}
		return o, "invoice:" + invID, nil
	}
	pi, e := paymentprotocol.SafeRef(charge["payment_intent"])
	if e != nil {
		return nil, "", safeError(e)
	}
	lookup, e := api("stripe", "GET", "checkout/sessions?payment_intent="+pi, nil, "")
	if e != nil {
		return nil, "", paymentError("Refund checkout reconciliation unconfirmed")
	}
	data, ok := lookup["data"].([]any)
	if !ok || len(data) != 1 {
		return nil, "", paymentError("Checkout session for charge not unique")
	}
	session = object(data[0])
	if text(session, "payment_intent") != pi {
		return nil, "", paymentError("Refund checkout binding mismatch")
	}
	var o map[string]any
	e = s.tx(false, func(tx *sql.Tx) error {
		var e error
		o, e = s.order(tx, text(session, "client_reference_id"), "stripe", cfg)
		return e
	})
	if e != nil {
		return nil, "", e
	}
	if text(o, "kind") != "once" || text(session, "id") != text(o, "provider_ref") || text(session, "mode") != "payment" {
		return nil, "", paymentError("Refund checkout binding mismatch")
	}
	if a, b := text(charge, "customer"), text(session, "customer"); a != "" && b != "" && a != b {
		return nil, "", paymentError("Customer mismatch")
	}
	receipt = "checkout:" + text(session, "id")
	return o, receipt, nil
}

func (s *PersistentService) applyLifecycle(orderID, receipt, reason string, cfg ProviderConfig, actor string) (string, error) {
	status := ""
	e := s.tx(true, func(tx *sql.Tx) error {
		o, e := s.order(tx, orderID, "stripe", cfg)
		if e != nil {
			return e
		}
		if terminal(text(o, "state")) {
			status = text(o, "state")
			return nil
		}
		r, e := row(tx, `SELECT * FROM central_payment_receipts WHERE provider='stripe' AND receipt_id=?`, receipt)
		if e != nil {
			return e
		}
		if r != nil {
			if text(r, "order_id") != orderID || text(r, "context_hash") != text(o, "context_hash") || r["amount"] != o["amount"] || text(r, "currency") != text(o, "currency") {
				return paymentError("Refund receipt binding mismatch")
			}
		}
		if reason == "refunded" || reason == "disputed_lost" {
			if text(o, "kind") != "once" {
				return paymentError("Subscription refund requires review")
			}
			if _, e = tx.Exec(`UPDATE central_payment_orders SET state=?,updated=? WHERE id=?`, reason, s.a.Now(), orderID); e != nil {
				return ErrStorage
			}
			if r == nil {
				if _, e = tx.Exec(`INSERT INTO central_payment_receipts(provider,receipt_id,order_id,amount,currency,period_end,state,created,context_hash) VALUES('stripe',?,?,?,?,0,?,?,?)`, receipt, orderID, o["amount"], o["currency"], reason, s.a.Now(), o["context_hash"]); e != nil {
					return ErrStorage
				}
			} else {
				if _, e = tx.Exec(`UPDATE central_payment_receipts SET state=? WHERE provider='stripe' AND receipt_id=?`, reason, receipt); e != nil {
					return ErrStorage
				}
			}
			if !IsReservedOrder(text(o, "id"), text(o, "owner_id"), text(o, "product_ref")) {
				if _, e = s.opts.Projector.RevokeOrderInTx(tx, orderID, reason); e != nil {
					return paymentError("License revocation could not be acknowledged")
				}
			}
			if e = s.terminalAccounting(tx, orderID, reason); e != nil {
				return e
			}
			if _, e = tx.Exec(`UPDATE central_payment_reviews SET state='closed',updated=? WHERE order_id=?`, s.a.Now(), orderID); e != nil {
				return ErrStorage
			}
			status = reason
			return s.audit(tx, actor, "order."+reason, orderID)
		}
		if _, e = tx.Exec(`UPDATE central_payment_orders SET state='manual_review',updated=? WHERE id=?`, s.a.Now(), orderID); e != nil {
			return ErrStorage
		}
		if r != nil {
			if _, e = tx.Exec(`UPDATE central_payment_receipts SET state='paid_review' WHERE provider='stripe' AND receipt_id=?`, receipt); e != nil {
				return ErrStorage
			}
		}
		if e = s.review(tx, orderID, reason); e != nil {
			return e
		}
		status = "manual_review"
		return s.audit(tx, actor, "order.review", orderID)
	})
	return status, e
}
