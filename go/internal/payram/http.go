package payram

// http.go — the HTTP shape of the PayRam API, isolated here.
//
// TO BE VERIFIED AGAINST THE REAL PAYRAM API BEFORE ENABLING. Assumed:
//
//	POST {base}/api/v1/payment-requests
//	     Authorization: Bearer <api key>, Content-Type: application/json
//	     {"amount":"12.34","currency":"USD","customer_reference":"sco_…",
//	      "accepted":["USDT:TRON",…],"description":"…","callback_url":"…",
//	      "expires_in":3600}
//	  -> 200/201 {"id","pay_url","address","network","coin","amount_crypto",
//	              "expires_at","status"[,"amount","currency"]}
//	GET  {base}/api/v1/payment-requests/{id}
//	  -> the same object plus "confirmations","required_confirmations",
//	     "amount_paid_crypto"
//	GET  {base}/api/v1/payment-requests?limit=1   (connection test)
//	Webhook: POST to the centre, header X-PayRam-Signature:
//	     "sha256=<hex HMAC-SHA256(webhook secret, raw body)>";
//	     body {"id":<event id>,"type":…,"data":{"id":<payment request id>,
//	     "customer_reference":…}} (also accepted: "event_id",
//	     "payment_request_id" at the top level).
//	expires_at: unix seconds or RFC 3339. Status words: pending|created|
//	     waiting -> pending; confirming|paid_unconfirmed|detected ->
//	     confirming; paid|completed|confirmed|success -> confirmed;
//	     underpaid|partially_paid -> underpaid; expired -> expired;
//	     cancelled|canceled|failed -> failed.

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// SignatureHeader is the assumed webhook signature header.
const SignatureHeader = "X-PayRam-Signature"

// HTTPClient talks to a real PayRam server.
type HTTPClient struct {
	// HTTP overrides the transport (tests); nil = a 15 s client that does
	// not follow redirects.
	HTTP *http.Client
}

func (h HTTPClient) client() *http.Client {
	if h.HTTP != nil {
		return h.HTTP
	}
	return &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// ValidBaseURL reports whether u is an acceptable server URL: https,
// a host, no credentials, query or fragment.
func ValidBaseURL(u string) bool {
	p, err := url.Parse(u)
	if err != nil || p.Scheme != "https" || p.Host == "" || p.User != nil || p.RawQuery != "" || p.Fragment != "" || len(u) > 300 {
		return false
	}
	return !strings.ContainsAny(u, " \t\r\n\"'<>\\")
}

func endpoint(base, path string) string { return strings.TrimRight(base, "/") + path }

type wireInvoice struct {
	ID                    string          `json:"id"`
	Reference             string          `json:"customer_reference"`
	Status                string          `json:"status"`
	Amount                json.RawMessage `json:"amount"`
	Currency              string          `json:"currency"`
	PayURL                string          `json:"pay_url"`
	Address               string          `json:"address"`
	Coin                  string          `json:"coin"`
	Network               string          `json:"network"`
	AmountCrypto          json.RawMessage `json:"amount_crypto"`
	PaidCrypto            json.RawMessage `json:"amount_paid_crypto"`
	ExpiresAt             json.RawMessage `json:"expires_at"`
	Confirmations         int64           `json:"confirmations"`
	RequiredConfirmations int64           `json:"required_confirmations"`
}

// decimal reads a JSON number or string as a decimal string.
func decimal(raw json.RawMessage) string {
	s := strings.TrimSpace(string(raw))
	if s == "" || s == "null" {
		return ""
	}
	if strings.HasPrefix(s, `"`) {
		var v string
		if json.Unmarshal(raw, &v) != nil {
			return ""
		}
		s = v
	}
	if !ValidAmount(s) {
		return ""
	}
	return s
}

func unixTime(raw json.RawMessage) int64 {
	s := strings.Trim(strings.TrimSpace(string(raw)), `"`)
	if n, err := strconv.ParseInt(s, 10, 64); err == nil {
		return n
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t.Unix()
	}
	return 0
}

// NormalizeStatus maps a server status word onto the centre's.
func NormalizeStatus(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "pending", "created", "waiting", "new", "open":
		return StatusPending
	case "confirming", "paid_unconfirmed", "detected", "processing":
		return StatusConfirming
	case "paid", "completed", "confirmed", "success", "succeeded":
		return StatusConfirmed
	case "underpaid", "partially_paid", "partial":
		return StatusUnderpaid
	case "expired":
		return StatusExpired
	case "cancelled", "canceled", "failed":
		return StatusFailed
	}
	return StatusPending
}

func (w wireInvoice) invoice() (Invoice, error) {
	if !ValidID(w.ID) {
		return Invoice{}, errors.New("payram: response without a valid id")
	}
	inv := Invoice{ID: w.ID, Reference: w.Reference, Status: NormalizeStatus(w.Status), Currency: strings.ToLower(w.Currency),
		PayURL: w.PayURL, Address: w.Address, Coin: strings.ToUpper(w.Coin), Network: strings.ToUpper(w.Network),
		AmountCrypto: decimal(w.AmountCrypto), PaidCrypto: decimal(w.PaidCrypto), ExpiresAt: unixTime(w.ExpiresAt),
		Confirmations: max(w.Confirmations, 0), RequiredConfirmations: max(w.RequiredConfirmations, 0)}
	if a := decimal(w.Amount); a != "" && inv.Currency != "" {
		inv.AmountMinor, _ = MinorAmount(a, inv.Currency)
	}
	if inv.PayURL != "" {
		if p, err := url.Parse(inv.PayURL); err != nil || p.Scheme != "https" {
			inv.PayURL = ""
		}
	}
	if len(inv.Address) > 200 || strings.ContainsAny(inv.Address, " <>\"'") {
		inv.Address = ""
	}
	return inv, nil
}

// do makes one call; the key never reaches an error.
func (h HTTPClient) do(ctx context.Context, cfg Config, method, path string, body any) ([]byte, error) {
	if !ValidBaseURL(cfg.BaseURL) || cfg.APIKey == "" {
		return nil, errors.New("payram: not configured")
	}
	var rd io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		rd = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint(cfg.BaseURL, path), rd)
	if err != nil {
		return nil, errors.New("payram: bad request")
	}
	req.Header.Set("Authorization", "Bearer "+cfg.APIKey)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := h.client().Do(req)
	if err != nil {
		return nil, scrub(err, cfg.APIKey)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, scrub(err, cfg.APIKey)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return nil, fmt.Errorf("payram: HTTP %d", resp.StatusCode)
	}
	return raw, nil
}

func scrub(err error, key string) error {
	msg := err.Error()
	if key != "" {
		msg = strings.ReplaceAll(msg, key, "[key]")
	}
	return errors.New("payram: " + msg)
}

// CreateInvoice creates one payment request.
func (h HTTPClient) CreateInvoice(ctx context.Context, cfg Config, r InvoiceRequest) (Invoice, error) {
	body := map[string]any{"amount": MajorAmount(r.AmountMinor, r.Currency), "currency": strings.ToUpper(r.Currency),
		"customer_reference": r.Reference, "accepted": r.Accepted, "description": r.Description, "expires_in": r.ExpiresIn}
	if r.CallbackURL != "" {
		body["callback_url"] = r.CallbackURL
	}
	raw, err := h.do(ctx, cfg, http.MethodPost, "/api/v1/payment-requests", body)
	if err != nil {
		return Invoice{}, err
	}
	var w wireInvoice
	if err := json.Unmarshal(raw, &w); err != nil {
		return Invoice{}, errors.New("payram: unreadable response")
	}
	return w.invoice()
}

// GetInvoice reads one payment request.
func (h HTTPClient) GetInvoice(ctx context.Context, cfg Config, id string) (Invoice, error) {
	if !ValidID(id) {
		return Invoice{}, errors.New("payram: invalid id")
	}
	raw, err := h.do(ctx, cfg, http.MethodGet, "/api/v1/payment-requests/"+url.PathEscape(id), nil)
	if err != nil {
		return Invoice{}, err
	}
	var w wireInvoice
	if err := json.Unmarshal(raw, &w); err != nil {
		return Invoice{}, errors.New("payram: unreadable response")
	}
	return w.invoice()
}

// Ping lists at most one payment request (authenticated, read-only).
func (h HTTPClient) Ping(ctx context.Context, cfg Config) error {
	raw, err := h.do(ctx, cfg, http.MethodGet, "/api/v1/payment-requests?limit=1", nil)
	if err != nil {
		return err
	}
	if !json.Valid(raw) {
		return errors.New("payram: unreadable response")
	}
	return nil
}

// Sign is the signature header value of body under secret.
func Sign(secret, body []byte) string {
	m := hmac.New(sha256.New, secret)
	m.Write(body)
	return "sha256=" + hex.EncodeToString(m.Sum(nil))
}

// VerifyWebhook checks X-PayRam-Signature and reads the event.
func (h HTTPClient) VerifyWebhook(secret, body []byte, header func(string) string) (Event, error) {
	return VerifyWebhook(secret, body, header)
}

// VerifyWebhook is the shared signature check (also used by Fake).
func VerifyWebhook(secret, body []byte, header func(string) string) (Event, error) {
	if len(secret) == 0 || header == nil {
		return Event{}, ErrSignature
	}
	got := strings.TrimSpace(header(SignatureHeader))
	want := Sign(secret, body)
	if got == "" || !hmac.Equal([]byte(got), []byte(want)) {
		return Event{}, ErrSignature
	}
	var w struct {
		ID        string `json:"id"`
		EventID   string `json:"event_id"`
		PaymentID string `json:"payment_request_id"`
		Reference string `json:"customer_reference"`
		Data      struct {
			ID        string `json:"id"`
			Reference string `json:"customer_reference"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &w); err != nil {
		return Event{}, errors.New("payram: unreadable webhook")
	}
	ev := Event{ID: w.ID, InvoiceID: w.Data.ID, Reference: w.Data.Reference}
	if w.EventID != "" {
		ev.ID = w.EventID
	}
	if ev.InvoiceID == "" {
		ev.InvoiceID = w.PaymentID
	}
	if ev.Reference == "" {
		ev.Reference = w.Reference
	}
	if !ValidID(ev.ID) || !ValidID(ev.InvoiceID) {
		return Event{}, errors.New("payram: webhook without event or invoice id")
	}
	return ev, nil
}
