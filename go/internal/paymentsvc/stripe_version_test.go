package paymentsvc

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

type versionProbeTransport func(*http.Request) (*http.Response, error)

func (f versionProbeTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func TestSoftwareStripeVersionIsExplicitAndDoesNotMutateCaller(t *testing.T) {
	calls := 0
	raw := versionProbeTransport(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.Header.Get("Stripe-Version") != StripeAPIVersion {
			t.Fatal("software API version not pinned")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{}`)), Header: make(http.Header), Request: r}, nil
	})
	req, _ := http.NewRequest("GET", "https://api.stripe.com/v1/invoices/in_synthetic", nil)
	req.Header.Set("Stripe-Version", "caller-version")
	response, e := (softwareStripeTransport{base: raw}).RoundTrip(req)
	if e != nil {
		t.Fatal(e)
	}
	response.Body.Close()
	if calls != 1 || req.Header.Get("Stripe-Version") != "caller-version" {
		t.Fatal("caller request or retries changed")
	}
}
