package seatcheckout

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// SetCustomerEmail (c92a accounts.set_email) updates a Stripe customer's
// e-mail; renewals and receipts then go to the new address.
func (h HTTPClient) SetCustomerEmail(ctx context.Context, key, customer, email string) error {
	if !customerIDRe.MatchString(customer) || email == "" || len(email) > 254 || strings.ContainsAny(email, "\r\n") {
		return errors.New("stripe: invalid customer update")
	}
	endpoint := h.Endpoint
	if endpoint == "" {
		endpoint = "https://api.stripe.com"
	}
	client := h.HTTP
	if client == nil {
		client = &http.Client{Timeout: 20 * time.Second}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint+"/v1/customers/"+customer, strings.NewReader(url.Values{"email": {email}}.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+key)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("stripe request: %w", scrub(err, key))
	}
	defer resp.Body.Close()
	var body struct {
		ID string `json:"id"`
	}
	if err := decodeLimited(resp, &body); err != nil || resp.StatusCode != http.StatusOK || body.ID != customer {
		return fmt.Errorf("stripe customer update status %d", resp.StatusCode)
	}
	return nil
}
