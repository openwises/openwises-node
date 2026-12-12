package instanceweb

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
)

type stripeGoneRT struct {
	status int
	body   string
}

func (r stripeGoneRT) RoundTrip(*http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: r.status, Body: io.NopCloser(strings.NewReader(r.body)), Header: http.Header{}}, nil
}

// Deleting a user whose Stripe subscription is already gone must not block
// on the provider (pilot node 2026-11-21).
func TestStripeSubscriptionGone(t *testing.T) {
	a := portalUsersApp(t)
	ctx := context.Background()
	if err := a.Store.KVSet(ctx, "pay_stripe_api_key", "sk_test_x", 1); err != nil {
		t.Skip("kv not writable in this fixture: ", err)
	}
	_ = a.Store.KVSet(ctx, "pay_stripe_environment", "test", 1)
	stripeGoneCheck = true
	defer func() { stripeGoneCheck = false }()
	for _, c := range []struct {
		rt   stripeGoneRT
		gone bool
	}{
		{stripeGoneRT{404, `{"error":{"type":"invalid_request_error","code":"resource_missing"}}`}, true},
		{stripeGoneRT{401, `{"error":{"type":"invalid_request_error","code":"api_key_expired"}}`}, true},
		{stripeGoneRT{200, `{"id":"sub_1","status":"canceled"}`}, true},
		{stripeGoneRT{200, `{"id":"sub_1","status":"active","cancel_at_period_end":false}`}, false},
		{stripeGoneRT{500, `{}`}, false},
	} {
		a.PayTransport = c.rt
		if got := a.stripeSubscriptionGone(ctx, "sub_1"); (got != "") != c.gone {
			t.Errorf("%d %s: %q", c.rt.status, c.rt.body, got)
		}
	}
}
