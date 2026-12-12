package paymentprotocol

import (
	"encoding/json"
	"fmt"
	"math/big"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"
)

func checkoutDecimalAmount(value any) (*big.Rat, bool) {
	// Decimal(float) preserves the binary64 value; Decimal(str(float))
	// would change the provider request at some half-ULP boundaries.
	switch v := value.(type) {
	case bool:
		if v {
			return big.NewRat(1, 1), true
		}
		return big.NewRat(0, 1), true
	case float64:
		r := new(big.Rat).SetFloat64(v)
		return r, r != nil
	case json.Number:
		if strings.ContainsAny(string(v), ".eE") {
			f, err := strconv.ParseFloat(string(v), 64)
			if err != nil {
				return nil, false
			}
			r := new(big.Rat).SetFloat64(f)
			return r, r != nil
		}
	}
	return new(big.Rat).SetString(pyString(value))
}

// CheckoutOptions names existing hosted return paths. They are not payment facts.
type CheckoutOptions struct{ ReturnPath, WebhookPath string }

func checkoutRequired(o Object, key string) (any, error) {
	v, ok := o[key]
	if !ok {
		return nil, sourceError("KeyError", "'"+key+"'")
	}
	return v, nil
}

func checkoutIntervalCount(order Object) (string, error) {
	v, exists := order["interval_count"]
	if !exists {
		v = int64(1)
	}
	n, ok := integer(v)
	interval, isString := order["interval"].(string)
	if !ok || !isString || (interval != "month" && interval != "year") ||
		(n.Cmp(big.NewInt(1)) != 0 && n.Cmp(big.NewInt(3)) != 0 && n.Cmp(big.NewInt(6)) != 0) ||
		(interval == "year" && n.Cmp(big.NewInt(1)) != 0) {
		return "", paymentError("Unsupported subscription interval")
	}
	return n.String(), nil
}

func hostedURL(raw, provider string) error {
	allowed := func(host string) bool {
		host = strings.ToLower(host)
		return provider == "stripe" && host == "checkout.stripe.com" ||
			provider == "nowpayments" && (host == "nowpayments.io" || host == "invoice.nowpayments.io")
	}
	u, err := url.Parse(raw)
	if err != nil {
		// Python checks host/user/scheme before accessing its validated port.
		if strings.HasPrefix(strings.ToLower(raw), "https://") {
			authority := strings.FieldsFunc(raw[len("https://"):], func(r rune) bool { return r == '/' || r == '?' || r == '#' })
			if len(authority) != 0 && !strings.Contains(authority[0], "@") {
				host, port, found := strings.Cut(authority[0], ":")
				if found && allowed(host) {
					if _, e := strconv.Atoi(port); e != nil {
						return sourceError("ValueError", fmt.Sprintf("Port could not be cast to integer value as '%s'", port))
					}
				}
			}
		}
		return paymentError("Unexpected hosted checkout URL")
	}
	if u.Scheme != "https" || !allowed(u.Hostname()) || (u.User != nil && u.User.Username() != "") {
		return paymentError("Unexpected hosted checkout URL")
	}
	if port := u.Port(); port != "" {
		n, e := strconv.Atoi(port)
		if e != nil || n < 0 || n > 65535 {
			return sourceError("ValueError", "Port out of range 0-65535")
		}
		if n != 443 {
			return paymentError("Unexpected hosted checkout URL")
		}
	}
	return nil
}

// CreateCheckout calls only the explicit bound API. An error after that call can
// mean the provider accepted the request: the caller must preserve uncertainty.
func CreateCheckout(provider string, order Object, base string, api API, opts CheckoutOptions) (string, string, error) {
	if provider != "stripe" && provider != "nowpayments" {
		return "", "", paymentError("Unsupported payment provider")
	}
	kind, err := checkoutRequired(order, "kind")
	if err != nil {
		return "", "", err
	}
	subscription := kind == "subscription"
	if subscription && provider != "stripe" {
		return "", "", paymentError("Automatic subscriptions require Stripe")
	}
	id, err := checkoutRequired(order, "id")
	if err != nil {
		return "", "", err
	}
	currency, err := checkoutRequired(order, "currency")
	if err != nil {
		return "", "", err
	}
	amount, err := checkoutRequired(order, "amount")
	if err != nil {
		return "", "", err
	}
	nameValue, err := checkoutRequired(order, "plan_name")
	if err != nil {
		return "", "", err
	}
	name, ok := nameValue.(string)
	if !ok || !utf8.ValidString(name) {
		return "", "", paymentError("Invalid plan name")
	}
	runes := []rune(name)
	if len(runes) > 150 {
		name = string(runes[:150])
	}
	returnPath, webhookPath := opts.ReturnPath, opts.WebhookPath
	if returnPath == "" {
		returnPath = "/portal/billing"
	}
	if webhookPath == "" {
		webhookPath = "/payments/webhook/nowpayments"
	}
	var data Object
	path, idempotency := "checkout/sessions", pyString(id)
	if provider == "stripe" {
		mode := "payment"
		if subscription {
			mode = "subscription"
		}
		data = Object{"mode": mode, "client_reference_id": id, "adaptive_pricing[enabled]": "false", "allow_promotion_codes": "false",
			"metadata[local_order]": id, "success_url": base + returnPath + "?result=returned", "cancel_url": base + returnPath + "?result=canceled",
			"line_items[0][quantity]": "1", "line_items[0][price_data][currency]": currency,
			"line_items[0][price_data][unit_amount]": pyString(amount), "line_items[0][price_data][product_data][name]": name}
		if subscription {
			interval, e := checkoutRequired(order, "interval")
			if e != nil {
				return "", "", e
			}
			data["line_items[0][price_data][recurring][interval]"] = interval
			data["subscription_data[metadata][local_order]"] = id
			count, e := checkoutIntervalCount(order)
			if e != nil {
				return "", "", e
			}
			if count != "1" {
				data["line_items[0][price_data][recurring][interval_count]"] = count
			}
		}
	} else {
		// This is the source's invoice request value, never a cash ledger amount.
		r, ok := checkoutDecimalAmount(amount)
		if !ok {
			return "", "", paymentError("Invalid payment amount")
		}
		r.Quo(r, big.NewRat(100, 1))
		price, _ := r.Float64()
		data = Object{"price_amount": price, "price_currency": currency, "order_id": id, "order_description": name,
			"ipn_callback_url": base + webhookPath, "success_url": base + returnPath + "?result=returned", "cancel_url": base + returnPath + "?result=canceled"}
		path, idempotency = "invoice", ""
	}
	if api == nil {
		return "", "", paymentError("Payment API is not configured")
	}
	result, err := api(provider, "POST", path, data, idempotency)
	if err != nil {
		return "", "", err
	}
	urlKey := "url"
	if provider == "nowpayments" {
		urlKey = "invoice_url"
	}
	raw, _ := result[urlKey].(string)
	if err := hostedURL(raw, provider); err != nil {
		return "", "", err
	}
	ref, err := safeRef(result["id"])
	if err != nil {
		return "", "", err
	}
	return ref, raw, nil
}
