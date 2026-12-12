package paymentsvc

import (
	"math/big"
	"net/http"

	"openwises/platform/internal/paymentprotocol"
)

// This is an explicitly tested software-engine contract, not a change to the
// merchant account, webhook destination or existing seat-payment integration.
// Source: https://docs.stripe.com/api/versioning (reviewed 2026-11-15).
const StripeAPIVersion = "2026-10-28.endive"

type softwareStripeTransport struct{ base http.RoundTripper }

func (t softwareStripeTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Scheme == "https" && r.URL.Host == "api.stripe.com" {
		r = r.Clone(r.Context())
		r.Header = r.Header.Clone()
		r.Header.Set("Stripe-Version", StripeAPIVersion)
	}
	return t.base.RoundTrip(r)
}

func invoiceTermsMatch(invoice, order, subscription map[string]any, now int64) bool {
	if invoiceSubscription(invoice) != text(subscription, "id") || text(invoice, "customer") != text(subscription, "customer") || text(invoice, "currency") != text(order, "currency") || text(invoice, "collection_method") != "charge_automatically" {
		return false
	}
	reason := text(invoice, "billing_reason")
	if reason != "subscription_create" && reason != "subscription_cycle" {
		return false
	}
	due, dok := number(invoice, "amount_due")
	paid, pok := number(invoice, "amount_paid")
	remaining, rok := number(invoice, "amount_remaining")
	expected, eok := number(order, "amount")
	if !dok || !pok || !rok || !eok || due != expected || paid != expected || remaining != 0 {
		return false
	}
	lines := object(invoice["lines"])
	more, mok := lines["has_more"].(bool)
	data, aok := lines["data"].([]any)
	if !mok || more || !aok || len(data) != 1 {
		return false
	}
	line := object(data[0])
	amount, amok := number(line, "amount")
	qty, qok := number(line, "quantity")
	if !amok || !qok || amount != expected || qty != 1 || text(line, "currency") != text(order, "currency") {
		return false
	}
	if decimal := text(line, "quantity_decimal"); decimal != "" {
		n, ok := new(big.Rat).SetString(decimal)
		if !ok || n.Cmp(big.NewRat(1, 1)) != 0 {
			return false
		}
	}
	parent := object(line["parent"])
	details := object(parent["subscription_item_details"])
	prorated, prorok := details["proration"].(bool)
	if text(parent, "type") != "subscription_item_details" || text(details, "subscription") != text(subscription, "id") || !prorok || prorated {
		return false
	}
	items, ok := object(subscription["items"])["data"].([]any)
	if !ok || len(items) != 1 {
		return false
	}
	item := object(items[0])
	if text(details, "subscription_item") == "" || text(details, "subscription_item") != text(item, "id") {
		return false
	}
	pricing := object(line["pricing"])
	if text(pricing, "type") != "price_details" || text(object(pricing["price_details"]), "price") == "" || text(object(pricing["price_details"]), "price") != text(object(item["price"]), "id") {
		return false
	}
	start, sok := number(object(line["period"]), "start")
	end, endok := number(object(line["period"]), "end")
	return sok && endok && start >= 0 && start <= now && end > start && end > now && end <= now+400*86400
}

// verifyIntentCollection requires fresh captured Stripe money. Signed event
// fields or invoice.amount_paid alone can include out-of-band collection.
func verifyIntentCollection(api paymentprotocol.API, cfg ProviderConfig, pi string, amount int64, currency, customer string) bool {
	id, e := paymentprotocol.SafeRef(pi)
	if e != nil {
		return false
	}
	intent, e := api("stripe", "GET", "payment_intents/"+id, nil, "")
	if e != nil {
		return false
	}
	live, ok := intent["livemode"].(bool)
	paid, pok := number(intent, "amount_received")
	declared, dok := number(intent, "amount")
	if !ok || live == cfg.Test || text(intent, "id") != id || text(intent, "status") != "succeeded" || !pok || !dok || paid != amount || declared != amount || text(intent, "currency") != currency || customer != "" && text(intent, "customer") != customer {
		return false
	}
	chargeID, e := paymentprotocol.SafeRef(intent["latest_charge"])
	if e != nil {
		return false
	}
	charge, e := api("stripe", "GET", "charges/"+chargeID, nil, "")
	if e != nil {
		return false
	}
	clive, cok := charge["livemode"].(bool)
	total, tok := number(charge, "amount")
	captured, capok := number(charge, "amount_captured")
	refunded, rok := number(charge, "amount_refunded")
	disputed, dispok := charge["disputed"].(bool)
	return cok && clive != cfg.Test && text(charge, "id") == chargeID && text(charge, "payment_intent") == id && tok && capok && total == amount && captured == amount && rok && refunded == 0 && dispok && !disputed && truth(charge["paid"]) && text(charge, "currency") == currency && (customer == "" || text(charge, "customer") == customer)
}

// invoicePaymentEvidence follows the modern invoice_payment relationship. The
// original contract supports one full Stripe payment per frozen invoice; an
// OOB, partial, multi-payment or incomplete page remains an explicit review.
func invoicePaymentEvidence(api paymentprotocol.API, cfg ProviderConfig, invoice map[string]any) (string, bool) {
	id, e := paymentprotocol.SafeRef(invoice["id"])
	if e != nil {
		return "", false
	}
	live, lok := invoice["livemode"].(bool)
	amount, aok := number(invoice, "amount_paid")
	if !lok || live == cfg.Test || !aok || amount <= 0 || text(invoice, "status") != "paid" || text(invoice, "customer") == "" {
		return "", false
	}
	if text(invoice, "subscription") == "" && text(object(invoice["parent"]), "type") != "subscription_details" {
		return "", false
	}
	list, e := api("stripe", "GET", "invoice_payments?invoice="+id+"&status=paid&limit=100", nil, "")
	if e != nil {
		return "", false
	}
	data, ok := list["data"].([]any)
	if !ok || len(data) != 1 || truth(list["has_more"]) {
		return "", false
	}
	payment := object(data[0])
	live, lok = payment["livemode"].(bool)
	paid, pok := number(payment, "amount_paid")
	ref := object(payment["payment"])
	if !lok || live == cfg.Test || text(payment, "invoice") != id || text(payment, "status") != "paid" || !pok || paid != amount || text(payment, "currency") != text(invoice, "currency") || text(ref, "type") != "payment_intent" {
		return "", false
	}
	pi, e := paymentprotocol.SafeRef(ref["payment_intent"])
	if e != nil {
		return "", false
	}
	return pi, verifyIntentCollection(api, cfg, pi, amount, text(invoice, "currency"), text(invoice, "customer"))
}
