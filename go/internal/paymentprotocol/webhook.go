package paymentprotocol

import (
	"crypto/hmac"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"strings"
	"unicode/utf8"
)

type Ports struct {
	API                API
	Lookup             func(id, provider string) (Object, error)
	Settle             func(order Object, args []any, kwargs Object) (any, error)
	SubscriptionUpdate func(id string, order, subscription Object) error
	Refund             func(order Object, reason string) (any, error)
}

func lookup(ports Ports, id, provider string) (Object, error) {
	if ports.Lookup == nil {
		return nil, paymentError("Payment order lookup required")
	}
	return ports.Lookup(id, provider)
}
func settle(ports Ports, order Object, args []any, kwargs Object) (any, error) {
	if ports.Settle == nil {
		return nil, paymentError("Payment settlement callback required")
	}
	return ports.Settle(order, args, kwargs)
}
func subid(invoice Object) any {
	if truthy(invoice["subscription"]) {
		return invoice["subscription"]
	}
	return asObject(asObject(invoice["parent"])["subscription_details"])["subscription"]
}
func cents(v any) (*big.Int, error) {
	s := pyString(v)
	r, ok := new(big.Rat).SetString(s)
	if !ok {
		return nil, paymentError("Invalid payment amount")
	}
	r.Mul(r, big.NewRat(100, 1))
	if !r.IsInt() {
		return nil, paymentError("Invalid payment precision")
	}
	return new(big.Int).Set(r.Num()), nil
}
func sourceInt(v any) (*big.Int, error) {
	if n, ok := integer(v); ok {
		return n, nil
	}
	if s, ok := v.(string); ok {
		n, yes := new(big.Int).SetString(strings.TrimSpace(s), 10)
		if yes {
			return n, nil
		}
		return nil, sourceError("ValueError", fmt.Sprintf("invalid literal for int() with base 10: '%s'", s))
	}
	if v == nil {
		return nil, sourceError("TypeError", "int() argument must be a string, a bytes-like object or a real number, not 'NoneType'")
	}
	f, ok := v.(json.Number)
	if ok {
		r, yes := new(big.Rat).SetString(string(f))
		if yes {
			return new(big.Int).Quo(r.Num(), r.Denom()), nil
		}
	}
	return nil, sourceError("ValueError", "Invalid integer")
}
func chargeOrder(ports Ports, provider string, charge Object) (Object, error) {
	if truthy(charge["invoice"]) {
		ref, e := safeRef(charge["invoice"])
		if e != nil {
			return nil, e
		}
		inv, e := requireAPI(ports.API, provider, "GET", "invoices/"+ref)
		if e != nil {
			return nil, e
		}
		sid, e := safeRef(subid(inv))
		if e != nil {
			return nil, e
		}
		sub, e := requireAPI(ports.API, provider, "GET", "subscriptions/"+sid)
		if e != nil {
			return nil, e
		}
		order, e := lookup(ports, pyString(get(asObject(sub["metadata"]), "local_order", "")), provider)
		if e != nil {
			return nil, e
		}
		if order["kind"] != "subscription" {
			return nil, paymentError("Subscription order mismatch")
		}
		ref, e = safeRef(order["provider_ref"])
		if e != nil {
			return nil, e
		}
		session, e := requireAPI(ports.API, provider, "GET", "checkout/sessions/"+ref)
		if e != nil {
			return nil, e
		}
		if !equal(session["subscription"], sid) || !equal(session["client_reference_id"], order["id"]) {
			return nil, paymentError("Subscription checkout binding mismatch")
		}
		if pyString(get(inv, "customer", "")) != pyString(get(sub, "customer", "")) {
			return nil, paymentError("Customer mismatch")
		}
		return order, nil
	}
	ref, e := safeRef(charge["payment_intent"])
	if e != nil {
		return nil, e
	}
	sessions, e := requireAPI(ports.API, provider, "GET", "checkout/sessions?payment_intent="+ref)
	if e != nil {
		return nil, e
	}
	data := array(sessions["data"])
	if len(data) != 1 {
		return nil, paymentError("Checkout session for charge not unique")
	}
	session := asObject(data[0])
	order, e := lookup(ports, pyString(get(session, "client_reference_id", "")), provider)
	if e != nil {
		return nil, e
	}
	if !equal(session["id"], order["provider_ref"]) {
		return nil, paymentError("Checkout mismatch")
	}
	return order, nil
}

// VerifyWebhook authenticates only the provider message. Caller-owned ports
// must establish order/merchant/customer authority and durable effects.
func VerifyWebhook(provider string, body []byte, signature string, cfg Config, ports Ports, clock float64) (any, error) {
	if len(body) > 65536 {
		return nil, paymentError("Webhook too large")
	}
	if !providerOK(provider) {
		return nil, paymentError("Unsupported payment provider")
	}
	secret, ok := cfg.get("webhook_secret").(string)
	if !ok || secret == "" {
		return nil, paymentError("Webhook is not configured")
	}
	if provider == "stripe" {
		if e := StripeSignature(body, signature, secret, clock); e != nil {
			return nil, e
		}
	}
	raw, e := decodeJSON(body, true)
	if e != nil {
		return nil, e
	}
	payload, ok := raw.(map[string]any)
	if !ok {
		return nil, paymentError("Invalid callback JSON")
	}
	if provider == "nowpayments" {
		can, e := CanonicalNOW(payload)
		if e != nil {
			return nil, e
		}
		if !utf8.ValidString(can) {
			return nil, sourceError("UnicodeEncodeError", "surrogates not allowed")
		}
		m := hmac.New(sha512.New, []byte(secret))
		m.Write([]byte(can))
		want := hex.EncodeToString(m.Sum(nil))
		if !hmac.Equal([]byte(want), []byte(signature)) {
			return nil, paymentError("Invalid webhook signature")
		}
		if payload["payment_status"] != "finished" {
			return "pending", nil
		}
		ref, e := safeRef(payload["payment_id"])
		if e != nil {
			return nil, e
		}
		payment, e := requireAPI(ports.API, provider, "GET", "payment/"+ref)
		if e != nil {
			return nil, e
		}
		if payment["payment_status"] != "finished" {
			return "pending", nil
		}
		order, e := lookup(ports, pyString(get(payment, "order_id", "")), provider)
		if e != nil {
			return nil, e
		}
		if pyString(get(payment, "invoice_id", "")) != pyString(order["provider_ref"]) {
			return nil, paymentError("Invoice mismatch")
		}
		paid, e := cents(payment["price_amount"])
		if e != nil {
			return nil, e
		}
		return settle(ports, order, []any{"payment:" + pyString(payment["payment_id"]), json.Number(paid.String()), strings.ToLower(pyString(get(payment, "price_currency", "")))}, Object{})
	}
	if truthy(cfg.get("connected_account")) && !equal(payload["account"], cfg.get("connected_account")) {
		return nil, paymentError("Webhook account mismatch")
	}
	live, ok := payload["livemode"].(bool)
	if !ok || live != !truthy(cfg.get("test")) {
		return nil, paymentError("Webhook environment mismatch")
	}
	kind := pyString(get(payload, "type", ""))
	obj := asObject(asObject(payload["data"])["object"])
	if kind == "checkout.session.completed" || kind == "checkout.session.async_payment_succeeded" {
		ref, e := safeRef(obj["id"])
		if e != nil {
			return nil, e
		}
		session, e := requireAPI(ports.API, provider, "GET", "checkout/sessions/"+ref)
		if e != nil {
			return nil, e
		}
		order, e := lookup(ports, pyString(get(session, "client_reference_id", "")), provider)
		if e != nil {
			return nil, e
		}
		if !equal(session["id"], order["provider_ref"]) {
			return nil, paymentError("Checkout mismatch")
		}
		if session["mode"] == "subscription" {
			return "awaiting_invoice", nil
		}
		if order["kind"] != "once" || session["payment_status"] != "paid" {
			return "pending", nil
		}
		return settle(ports, order, []any{"checkout:" + pyString(session["id"]), session["amount_total"], strings.ToLower(pyString(get(session, "currency", "")))}, Object{})
	}
	if kind == "invoice.paid" || kind == "invoice.payment_failed" || kind == "customer.subscription.deleted" || kind == "customer.subscription.updated" {
		var invoice Object
		var sid string
		if strings.HasPrefix(kind, "invoice.") {
			ref, e := safeRef(obj["id"])
			if e != nil {
				return nil, e
			}
			invoice, e = requireAPI(ports.API, provider, "GET", "invoices/"+ref)
			if e != nil {
				return nil, e
			}
			sid, e = safeRef(subid(invoice))
			if e != nil {
				return nil, e
			}
		} else {
			sid, e = safeRef(obj["id"])
			if e != nil {
				return nil, e
			}
		}
		sub, e := requireAPI(ports.API, provider, "GET", "subscriptions/"+sid)
		if e != nil {
			return nil, e
		}
		order, e := lookup(ports, pyString(get(asObject(sub["metadata"]), "local_order", "")), provider)
		if e != nil {
			return nil, e
		}
		if order["kind"] != "subscription" {
			return nil, paymentError("Subscription order mismatch")
		}
		ref, e := safeRef(order["provider_ref"])
		if e != nil {
			return nil, e
		}
		session, e := requireAPI(ports.API, provider, "GET", "checkout/sessions/"+ref)
		if e != nil {
			return nil, e
		}
		if !equal(session["subscription"], sid) || !equal(session["client_reference_id"], order["id"]) {
			return nil, paymentError("Subscription checkout binding mismatch")
		}
		items := array(asObject(sub["items"])["data"])
		if len(items) != 1 || !equal(get(asObject(items[0]), "quantity", json.Number("1")), json.Number("1")) {
			return nil, paymentError("Unsupported subscription items")
		}
		price := asObject(asObject(items[0])["price"])
		recurring := asObject(price["recurring"])
		if !equal(price["unit_amount"], order["amount"]) || !equal(price["currency"], order["currency"]) || !equal(recurring["interval"], order["interval"]) {
			return nil, paymentError("Subscription price mismatch")
		}
		count, valid := integer(get(recurring, "interval_count", json.Number("1")))
		want, e := checkoutIntervalCount(order)
		if !valid || e != nil || count.String() != want {
			return nil, paymentError("Subscription interval mismatch")
		}
		if ports.SubscriptionUpdate == nil {
			return nil, paymentError("Subscription update callback required")
		}
		if e := ports.SubscriptionUpdate(sid, clone(order).(Object), clone(sub).(Object)); e != nil {
			return nil, e
		}
		if kind != "invoice.paid" {
			return "subscription_updated", nil
		}
		if invoice["status"] != "paid" {
			return "pending", nil
		}
		if pyString(get(invoice, "customer", "")) != pyString(get(sub, "customer", "")) {
			return nil, paymentError("Customer mismatch")
		}
		ends := array(asObject(invoice["lines"])["data"])
		var end *big.Int
		if len(ends) == 0 {
			end, e = sourceInt(get(invoice, "period_end", json.Number("0")))
			if e != nil {
				return nil, e
			}
		} else {
			for _, line := range ends {
				n, err := sourceInt(get(asObject(asObject(line)["period"]), "end", json.Number("0")))
				if err != nil {
					return nil, err
				}
				if end == nil || n.Cmp(end) > 0 {
					end = n
				}
			}
		}
		return settle(ports, order, []any{"invoice:" + pyString(invoice["id"]), invoice["amount_paid"], strings.ToLower(pyString(get(invoice, "currency", ""))), json.Number(end.String())}, Object{"auto": sub["status"] == "active"})
	}
	if kind == "charge.refunded" {
		if ports.Refund == nil {
			return "ignored", nil
		}
		amount, aok := integer(obj["amount"])
		refunded, rok := integer(obj["amount_refunded"])
		if !aok || !rok || refunded.Cmp(amount) < 0 {
			return "ignored", nil
		}
		order, e := chargeOrder(ports, provider, obj)
		if e != nil {
			return nil, e
		}
		return ports.Refund(order, "Charge refunded")
	}
	if kind == "charge.dispute.closed" {
		if ports.Refund == nil || obj["status"] != "lost" {
			return "ignored", nil
		}
		ref, e := safeRef(obj["charge"])
		if e != nil {
			return nil, e
		}
		charge, e := requireAPI(ports.API, provider, "GET", "charges/"+ref)
		if e != nil {
			return nil, e
		}
		order, e := chargeOrder(ports, provider, charge)
		if e != nil {
			return nil, e
		}
		return ports.Refund(order, "Chargeback lost")
	}
	return "ignored", nil
}
