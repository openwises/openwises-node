package paymentsvc

import (
	"errors"
	"testing"
)

// The disabled contract answers default reads exactly like Python's
// PaymentService over an empty settings store.
func TestDisabledConfigDefaults(t *testing.T) {
	svc := DisabledService{}
	cfg, err := svc.Config("stripe")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Enabled || !cfg.Test || cfg.StripeMode != "direct" || cfg.APIKey != "" || cfg.MerchantProfile != "" {
		t.Fatalf("default config = %+v", cfg)
	}
	if _, err := svc.Config("paypal"); err == nil || err.Error() != "Unsupported payment provider" {
		t.Fatalf("paypal config error = %v (PayPal stays OFF and unknown)", err)
	}
	pub, err := svc.PublicConfig()
	if err != nil {
		t.Fatal(err)
	}
	if len(pub) != 2 || pub["stripe"].Enabled || pub["nowpayments"].Enabled ||
		pub["stripe"].APISet || pub["stripe"].WebhookSet || !pub["stripe"].Test {
		t.Fatalf("public config = %+v", pub)
	}
	offers, err := svc.Offers()
	if err != nil || len(offers) != 0 {
		t.Fatalf("offers = %v, %v", offers, err)
	}
}

// Every value-moving operation refuses explicitly — never a silent
// success — with Python's unavailable message.
func TestDisabledRefusals(t *testing.T) {
	svc := DisabledService{}
	check := func(name string, err error) {
		t.Helper()
		if !errors.Is(err, ErrUnavailable) || err.Error() != "Payment provider is unavailable" {
			t.Fatalf("%s error = %v, want ErrUnavailable", name, err)
		}
		if !IsPaymentError(err) {
			t.Fatalf("%s error is not a PaymentError", name)
		}
	}
	check("SaveProvider", svc.SaveProvider("admin", "stripe", map[string]string{}))
	_, err := svc.SaveOffer("admin", map[string]string{})
	check("SaveOffer", err)
	_, _, err = svc.Checkout("buyer", "offer", "stripe")
	check("Checkout", err)
	_, err = svc.Orders("buyer")
	check("Orders", err)
	_, err = svc.Subscriptions("buyer")
	check("Subscriptions", err)
	check("Cancel", svc.Cancel("buyer", "sub_1"))
	_, err = svc.Webhook("stripe", []byte("{}"), "sig")
	check("Webhook", err)
	_, err = svc.DeliverPending(nil, 10)
	check("DeliverPending", err)
	// Unknown providers keep Python's distinct error even while
	// disabled.
	if _, _, err := svc.Checkout("buyer", "offer", "paypal"); err == nil ||
		err.Error() != "Unsupported payment provider" {
		t.Fatalf("paypal checkout error = %v", err)
	}
}
