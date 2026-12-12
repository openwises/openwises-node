// Package paymentsvc is the Go service contract for the website
// payment layer (payment_service.py + payment_routes.py), ported as
// an interface retaining the original refusal/error semantics. PersistentService
// composes the existing customer store, canonical hosted-payment protocol and
// caller-transaction license projector. Construction does not enable collection.
// New checkout additionally requires the explicit global collection capability;
// historical callbacks and reconciliation remain available while it is off.
// DisabledService remains the fail-closed no-service fallback. PayPal is not a
// software collection provider; it remains a separate referral payout surface.
package paymentsvc

import "errors"

// PaymentError mirrors payment_protocol.PaymentError: the message is
// the contract, compared verbatim by callers and tests.
type PaymentError struct{ Message string }

func (e *PaymentError) Error() string { return e.Message }

func paymentError(message string) *PaymentError { return &PaymentError{Message: message} }

// ErrUnavailable is the refusal every DisabledService operation
// returns: Python's checkout message for a disabled or
// uncredentialed provider.
var ErrUnavailable = paymentError("Payment provider is unavailable")

// ProviderConfig is one provider's stored settings (Python
// PaymentService.config): secrets are present only inside the
// service layer and never cross into PublicStatus.
type ProviderConfig struct {
	Enabled          bool
	Test             bool
	APIKey           string
	WebhookSecret    string
	ConnectedAccount string
	StripeMode       string
	MerchantProfile  string
}

// DefaultConfig is Python's fallback config for a provider with no
// stored settings.
func DefaultConfig() ProviderConfig {
	return ProviderConfig{Enabled: false, Test: true, StripeMode: "direct"}
}

// PublicStatus is Python's public_config row: booleans only, no
// secret material.
type PublicStatus struct {
	Enabled             bool
	Test                bool
	APISet              bool
	WebhookSet          bool
	ConnectedAccountSet bool
	StripeMode          string
	ProfileSet          bool
}

// Offer is a central_payment_offers row.
type Offer struct {
	ID            string
	ProductRef    string
	Name          string
	Amount        int64
	Currency      string
	Kind          string
	Interval      string
	IntervalCount int64
	Days          int64
	MaxInstances  int64
	Enabled       bool
}

// Order is a central_payment_orders row (Delivered is the EXISTS
// projection PaymentService.orders adds).
type Order struct {
	ID              string
	OwnerID         string
	OfferID         string
	ProductRef      string
	PlanName        string
	Amount          int64
	Currency        string
	Kind            string
	Interval        string
	IntervalCount   int64
	Days            int64
	MaxInstances    int64
	Provider        string
	ProviderRef     string
	CheckoutURL     string
	State           string
	Created         int64
	Updated         int64
	ProviderAccount string
	Environment     string
	OfferRevision   string
	ContextHash     string
	Delivered       bool
}

// Subscription is the public projection of a
// central_payment_subscriptions row.
type Subscription struct {
	ID                string
	State             string
	CancelAtPeriodEnd bool
	Updated           int64
}

// Transport is the provider API seam (Python PaymentService._api):
// an injected callable; a nil transport in a future implementation
// falls back to the protocol's api_request, exactly like Python.
type Transport func(provider, method, path string, data map[string]any, idempotency string) (map[string]any, error)

// Projector is the license projection seam (Python's projector
// port): the hub OrderLicenses surface.
type Projector interface {
	ProjectVerifiedPayment(factID string) (map[string]any, error)
	ValidateCheckoutContext(ctx map[string]any) error
}

// Accrual is the affiliate accrual seam: accrual failure never
// fails a payment in Python (it is reconcilable from payment
// facts), so implementations must swallow its errors at settle.
type Accrual interface {
	Accrue(order Order) error
}

// Service is the PaymentService contract. Error strings are
// Python's, verbatim:
//
//   - unknown provider:            "Unsupported payment provider"
//   - bad save_provider input:     "Invalid payment environment" /
//     "Invalid payment setting" / "Invalid Stripe merchant mode" /
//     "Payment credentials are required" /
//     "Confirm live collection before enabling" /
//     "Stripe environment mismatch" /
//     "The authorized Stripe connected account is required" /
//     "NOWPayments hosted invoices require live mode" /
//     "Resolve pending orders and subscriptions before changing the payment account or environment"
//   - bad offer input:             "Invalid offer amount or term" /
//     "Unsupported subscription interval" / "Invalid offer terms" /
//     "Invalid product" / "Invalid offer"
//   - buyer gate:                  PermissionError "A verified customer account is required"
//   - checkout:                    "Test payments are restricted to isolated transport tests" /
//     "Payment provider is unavailable" /
//     "Merchant connection profile required before checkout" /
//     "Offer unavailable" / "Automatic subscriptions require Stripe" /
//     "Manage the existing subscription first" /
//     "Earlier order terms differ" /
//     "Earlier request is uncertain; review before retrying" /
//     "A subscription checkout is pending" / "Too many checkout attempts" /
//     "License context preflight is unavailable" /
//     "Checkout unconfirmed; order retained for review"
//   - order/context binding:       "Unknown order" /
//     "Order payment context differs from the current provider"
//   - settle:                      "Payment amount/currency mismatch" /
//     "Invalid subscription period" / "Receipt bound to another order" /
//     "Subscription binding mismatch"
//   - webhook (test mode):         "Test payments cannot create live software entitlements"
//   - cancel:                      "Subscription unavailable" / "Cancellation unconfirmed"
//   - delivery batch:              ValueError "License account adapter mismatch" /
//     "Invalid delivery batch" / "License projection not acknowledged"
type Service interface {
	Config(provider string) (ProviderConfig, error)
	PublicConfig() (map[string]PublicStatus, error)
	SaveProvider(uid, provider string, form map[string]string) error
	SaveOffer(uid string, form map[string]string) (string, error)
	Offers() ([]Offer, error)
	Checkout(uid, offerID, provider string) (string, string, error)
	Orders(uid string) ([]Order, error)
	Subscriptions(uid string) ([]Subscription, error)
	Cancel(uid, subscriptionID string) error
	Webhook(provider string, body []byte, signature string) (string, error)
	DeliverPending(projector Projector, limit int) (int, error)
}

// Providers is Python's provider set, in config order.
var Providers = []string{"stripe", "nowpayments"}

func knownProvider(provider string) bool {
	return provider == "stripe" || provider == "nowpayments"
}

// DisabledService is the fail-closed no-service implementation. Reads that Python can answer
// from defaults alone (config / public_config / offers) answer the
// same way; every operation that could create, move or confirm
// value refuses explicitly with Python's unavailable message —
// never a silent success, never a partial write.
type DisabledService struct{}

func (DisabledService) Config(provider string) (ProviderConfig, error) {
	if !knownProvider(provider) {
		return ProviderConfig{}, paymentError("Unsupported payment provider")
	}
	return DefaultConfig(), nil
}

func (DisabledService) PublicConfig() (map[string]PublicStatus, error) {
	out := map[string]PublicStatus{}
	for _, p := range Providers {
		cfg := DefaultConfig()
		out[p] = PublicStatus{
			Enabled: cfg.Enabled, Test: cfg.Test,
			StripeMode: cfg.StripeMode,
		}
	}
	return out, nil
}

func (DisabledService) SaveProvider(uid, provider string, form map[string]string) error {
	if !knownProvider(provider) {
		return paymentError("Unsupported payment provider")
	}
	return ErrUnavailable
}

func (DisabledService) SaveOffer(uid string, form map[string]string) (string, error) {
	return "", ErrUnavailable
}

func (DisabledService) Offers() ([]Offer, error) { return []Offer{}, nil }

func (DisabledService) Checkout(uid, offerID, provider string) (string, string, error) {
	if !knownProvider(provider) {
		return "", "", paymentError("Unsupported payment provider")
	}
	return "", "", ErrUnavailable
}

func (DisabledService) Orders(uid string) ([]Order, error) {
	return nil, ErrUnavailable
}

func (DisabledService) Subscriptions(uid string) ([]Subscription, error) {
	return nil, ErrUnavailable
}

func (DisabledService) Cancel(uid, subscriptionID string) error { return ErrUnavailable }

func (DisabledService) Webhook(provider string, body []byte, signature string) (string, error) {
	if !knownProvider(provider) {
		return "", paymentError("Unsupported payment provider")
	}
	return "", ErrUnavailable
}

func (DisabledService) DeliverPending(projector Projector, limit int) (int, error) {
	return 0, ErrUnavailable
}

// IsPaymentError reports whether err is a contract PaymentError.
func IsPaymentError(err error) bool {
	var pe *PaymentError
	return errors.As(err, &pe)
}

var _ Service = DisabledService{}
