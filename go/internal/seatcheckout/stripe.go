package seatcheckout

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"openwises/platform/internal/instanceoffers"
)

// KeyFile is the platform Stripe restricted API key, in the portal
// state directory next to stripe-webhook.secret. It must be a regular
// file with no group/other permissions (0600). Absent or unusable =
// platform checkout not available.
const KeyFile = "stripe-api.key"

var keyRe = regexp.MustCompile(`^(rk|sk)_(live|test)_[A-Za-z0-9]{10,240}$`)

// LoadKey reads the key; ok=false when it is absent, not a private
// regular file, or malformed. The key never appears in an error.
func LoadKey(root string) (string, bool) {
	if root == "" {
		return "", false
	}
	path := filepath.Join(root, KeyFile)
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0o077 != 0 || st.Size() > 512 {
		return "", false
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", false
	}
	key := strings.TrimSpace(string(raw))
	if !keyRe.MatchString(key) {
		return "", false
	}
	return key, true
}

// KeyAvailable reports whether root holds a usable key.
func KeyAvailable(root string) bool { _, ok := LoadKey(root); return ok }

// SessionParams is one Checkout Session request.
type SessionParams struct {
	OrderRef    string // client_reference_id and Idempotency-Key
	Mode        string
	Interval    string // subscription: the offer period month | half_year | year
	Currency    string // lower case ISO 4217
	UnitAmount  int64  // minor units (single line; ignored when Lines is set)
	ProductName string
	// Lines are the separate buyer lines (buyer-pays: seat price,
	// platform service fee, payment processing fee), each its own
	// recurring line item so Stripe's invoice and receipt list them.
	Lines      []LineItem
	SuccessURL string
	CancelURL  string
	ExpiresAt  int64
	Locale     string
	Metadata   [][2]string // on the session and its payment intent
	// SubmitMessage is shown above Stripe's pay button (custom_text).
	SubmitMessage string
}

// LineItem is one line of a Checkout Session.
type LineItem struct {
	Name   string
	Amount int64 // minor units
}

// Session is the created session.
type Session struct{ ID, URL string }

// Client talks to the platform account: Checkout Sessions (create)
// and Subscriptions (update cancel_at_period_end, cancel now).
type Client interface {
	CreateCheckoutSession(ctx context.Context, key string, p SessionParams) (Session, error)
	// SetCancelAtPeriodEnd stops the renewal of subscription id.
	SetCancelAtPeriodEnd(ctx context.Context, key, id string) error
	// CancelSubscription ends subscription id now (refund / lost dispute).
	// An already cancelled or missing subscription is not an error.
	CancelSubscription(ctx context.Context, key, id string) error
}

var subIDRe = regexp.MustCompile(`^sub_[A-Za-z0-9]{6,250}$`)

func (h HTTPClient) call(ctx context.Context, key, method, path string, form url.Values, idem string) (int, string, error) {
	endpoint := h.Endpoint
	if endpoint == "" {
		endpoint = "https://api.stripe.com"
	}
	client := h.HTTP
	if client == nil {
		client = &http.Client{Timeout: 20 * time.Second}
	}
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint+path, body)
	if err != nil {
		return 0, "", err
	}
	req.Header.Set("Authorization", "Bearer "+key)
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if idem != "" {
		req.Header.Set("Idempotency-Key", idem)
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, "", fmt.Errorf("stripe request: %w", scrub(err, key))
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	var e struct {
		Error *struct {
			Type string `json:"type"`
			Code string `json:"code"`
		} `json:"error"`
	}
	_ = json.Unmarshal(raw, &e)
	kind := ""
	if e.Error != nil {
		kind = e.Error.Type + "/" + e.Error.Code
	}
	return resp.StatusCode, kind, nil
}

// SetCancelAtPeriodEnd posts cancel_at_period_end=true.
func (h HTTPClient) SetCancelAtPeriodEnd(ctx context.Context, key, id string) error {
	if !subIDRe.MatchString(id) {
		return errors.New("stripe: invalid subscription id")
	}
	status, kind, err := h.call(ctx, key, http.MethodPost, "/v1/subscriptions/"+id, url.Values{"cancel_at_period_end": {"true"}}, "")
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("stripe status %d %s", status, kind)
	}
	return nil
}

// CancelSubscription deletes the subscription (ends it now).
var sessionIDRe = regexp.MustCompile(`^cs_[A-Za-z0-9_]{6,250}$`)

// ExpireCheckoutSession ends an open Checkout Session (the buyer came
// back without paying).
func (h HTTPClient) ExpireCheckoutSession(ctx context.Context, key, id string) error {
	if !sessionIDRe.MatchString(id) {
		return errors.New("stripe: invalid session id")
	}
	status, kind, err := h.call(ctx, key, http.MethodPost, "/v1/checkout/sessions/"+id+"/expire", url.Values{}, "")
	if err != nil {
		return err
	}
	if status == http.StatusOK {
		return nil
	}
	return fmt.Errorf("stripe status %d %s", status, kind)
}

func (h HTTPClient) CancelSubscription(ctx context.Context, key, id string) error {
	if !subIDRe.MatchString(id) {
		return errors.New("stripe: invalid subscription id")
	}
	status, kind, err := h.call(ctx, key, http.MethodDelete, "/v1/subscriptions/"+id, nil, "")
	if err != nil {
		return err
	}
	if status == http.StatusOK || status == http.StatusNotFound || strings.HasSuffix(kind, "/resource_missing") {
		return nil
	}
	return fmt.Errorf("stripe status %d %s", status, kind)
}

// Form encodes p as the Stripe API form (exported for tests).
func (p SessionParams) Form() url.Values {
	f := url.Values{}
	f.Set("mode", p.Mode)
	f.Set("client_reference_id", p.OrderRef)
	f.Set("success_url", p.SuccessURL)
	f.Set("cancel_url", p.CancelURL)
	f.Set("expires_at", strconv.FormatInt(p.ExpiresAt, 10))
	if p.Locale != "" {
		f.Set("locale", p.Locale)
	}
	if p.SubmitMessage != "" {
		f.Set("custom_text[submit][message]", p.SubmitMessage)
	}
	lines := p.Lines
	if len(lines) == 0 {
		lines = []LineItem{{p.ProductName, p.UnitAmount}}
	}
	sub := p.Mode == "subscription"
	n := 0
	for _, l := range lines {
		if l.Amount <= 0 && len(lines) > 1 {
			continue // a zero line (e.g. no service fee on 1 cent) is left out
		}
		k := "line_items[" + strconv.Itoa(n) + "]"
		n++
		f.Set(k+"[quantity]", "1")
		f.Set(k+"[price_data][currency]", p.Currency)
		f.Set(k+"[price_data][unit_amount]", strconv.FormatInt(l.Amount, 10))
		f.Set(k+"[price_data][product_data][name]", l.Name)
		if sub {
			interval, count := instanceoffers.PeriodRecurring(p.Interval)
			f.Set(k+"[price_data][recurring][interval]", interval)
			f.Set(k+"[price_data][recurring][interval_count]", strconv.FormatInt(count, 10))
		}
	}
	for _, kv := range p.Metadata {
		f.Set("metadata["+kv[0]+"]", kv[1])
		if sub {
			f.Set("subscription_data[metadata]["+kv[0]+"]", kv[1])
		} else {
			f.Set("payment_intent_data[metadata]["+kv[0]+"]", kv[1])
		}
	}
	return f
}

// HTTPClient is the real Stripe API client.
type HTTPClient struct {
	// Endpoint overrides https://api.stripe.com (tests).
	Endpoint string
	HTTP     *http.Client
}

// CreateCheckoutSession posts /v1/checkout/sessions with the order ref
// as the idempotency key. Errors carry Stripe's error type/code only.
func (h HTTPClient) CreateCheckoutSession(ctx context.Context, key string, p SessionParams) (Session, error) {
	endpoint := h.Endpoint
	if endpoint == "" {
		endpoint = "https://api.stripe.com"
	}
	client := h.HTTP
	if client == nil {
		client = &http.Client{Timeout: 20 * time.Second}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint+"/v1/checkout/sessions", strings.NewReader(p.Form().Encode()))
	if err != nil {
		return Session{}, err
	}
	req.Header.Set("Authorization", "Bearer "+key)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Idempotency-Key", p.OrderRef)
	resp, err := client.Do(req)
	if err != nil {
		return Session{}, fmt.Errorf("stripe request: %w", scrub(err, key))
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return Session{}, fmt.Errorf("stripe read: %w", scrub(err, key))
	}
	var body struct {
		ID    string `json:"id"`
		URL   string `json:"url"`
		Error *struct {
			Type string `json:"type"`
			Code string `json:"code"`
		} `json:"error"`
	}
	_ = json.Unmarshal(raw, &body)
	if resp.StatusCode != http.StatusOK {
		kind := ""
		if body.Error != nil {
			kind = body.Error.Type + "/" + body.Error.Code
		}
		return Session{}, fmt.Errorf("stripe status %d %s", resp.StatusCode, kind)
	}
	if !strings.HasPrefix(body.ID, "cs_") || !strings.HasPrefix(body.URL, "https://checkout.stripe.com/") {
		return Session{}, errors.New("stripe: unexpected session response")
	}
	return Session{ID: body.ID, URL: body.URL}, nil
}

// scrub removes the key from an error text (a transport error can
// echo request details).
func scrub(err error, key string) error {
	if key != "" && strings.Contains(err.Error(), key) {
		return errors.New(strings.ReplaceAll(err.Error(), key, "[key]"))
	}
	return err
}
