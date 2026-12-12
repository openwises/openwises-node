package payram

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAmounts(t *testing.T) {
	for _, c := range []struct {
		minor int64
		cur   string
		want  string
	}{{2646, "usd", "26.46"}, {5, "eur", "0.05"}, {500, "jpy", "500"}, {0, "usd", "0.00"}} {
		if got := MajorAmount(c.minor, c.cur); got != c.want {
			t.Errorf("MajorAmount(%d,%s)=%s", c.minor, c.cur, got)
		}
		if back, ok := MinorAmount(c.want, c.cur); !ok || back != c.minor {
			t.Errorf("MinorAmount(%s)=%d %v", c.want, back, ok)
		}
	}
	if _, ok := MinorAmount("1.234", "usd"); ok {
		t.Error("sub-cent accepted")
	}
	if !AtLeast("26.460000", "26.46") || AtLeast("26.45", "26.46") || AtLeast("", "1") || AtLeast("1e3", "1") {
		t.Error("AtLeast")
	}
}

func TestValidBaseURL(t *testing.T) {
	for u, ok := range map[string]bool{"https://pay.example.com": true, "https://pay.example.com/base": true, "http://pay.example.com": false,
		"https://u:p@pay.example.com": false, "https://pay.example.com/?a=1": false, "https://pay.example.com/#x": false, "": false, "https://": false} {
		if ValidBaseURL(u) != ok {
			t.Errorf("ValidBaseURL(%q) != %v", u, ok)
		}
	}
}

func TestVerifyWebhook(t *testing.T) {
	secret := []byte("test-webhook-secret-0001")
	body := []byte(`{"id":"evt_1","type":"payment_request.updated","data":{"id":"pr_1","customer_reference":"sco_x"}}`)
	hdr := func(v string) func(string) string {
		return func(k string) string {
			if k == SignatureHeader {
				return v
			}
			return ""
		}
	}
	ev, err := VerifyWebhook(secret, body, hdr(Sign(secret, body)))
	if err != nil || ev.ID != "evt_1" || ev.InvoiceID != "pr_1" || ev.Reference != "sco_x" {
		t.Fatalf("valid: %+v %v", ev, err)
	}
	for _, bad := range []string{"", "sha256=00", Sign([]byte("other-secret-value"), body), Sign(secret, append(body, ' '))} {
		if _, err := VerifyWebhook(secret, body, hdr(bad)); err != ErrSignature {
			t.Errorf("signature %q accepted: %v", bad, err)
		}
	}
	if _, err := VerifyWebhook(nil, body, hdr(Sign(nil, body))); err != ErrSignature {
		t.Error("empty secret accepted")
	}
	flat := []byte(`{"event_id":"evt_2","payment_request_id":"pr_2"}`)
	if ev, err := VerifyWebhook(secret, flat, hdr(Sign(secret, flat))); err != nil || ev.ID != "evt_2" || ev.InvoiceID != "pr_2" {
		t.Fatalf("flat shape: %+v %v", ev, err)
	}
}

// The HTTP shape (to be verified against the real PayRam API) in one
// place: paths, bearer key, JSON fields; the key never reaches an error.
func TestHTTPClientWire(t *testing.T) {
	const key = "test-api-key-0001"
	var seen []string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.Method+" "+r.URL.RequestURI())
		if r.Header.Get("Authorization") != "Bearer "+key {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/payment-requests":
			raw, _ := io.ReadAll(r.Body)
			var in map[string]any
			_ = json.Unmarshal(raw, &in)
			if in["amount"] != "26.46" || in["currency"] != "USD" || in["customer_reference"] != "sco_1" {
				t.Errorf("create body %s", raw)
			}
			_, _ = w.Write([]byte(`{"id":"pr_9","customer_reference":"sco_1","status":"created","amount":"26.46","currency":"USD","pay_url":"https://pay.example.com/i/pr_9",
"address":"TAddr1","coin":"usdt","network":"tron","amount_crypto":"26.460000","expires_at":"2033-05-18T04:03:20Z"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/payment-requests/pr_9":
			_, _ = w.Write([]byte(`{"id":"pr_9","customer_reference":"sco_1","status":"completed","amount_crypto":"26.460000","amount_paid_crypto":26.46,
"confirmations":4,"required_confirmations":2,"expires_at":2000001800}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/payment-requests":
			_, _ = w.Write([]byte(`{"data":[]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	c := HTTPClient{HTTP: srv.Client()}
	cfg := Config{BaseURL: srv.URL + "/", APIKey: key}
	ctx := context.Background()
	inv, err := c.CreateInvoice(ctx, cfg, InvoiceRequest{Reference: "sco_1", AmountMinor: 2646, Currency: "usd", Accepted: []string{"USDT:TRON"}, ExpiresIn: 1800})
	if err != nil || inv.ID != "pr_9" || inv.Status != StatusPending || inv.AmountMinor != 2646 || inv.Coin != "USDT" || inv.Network != "TRON" ||
		inv.AmountCrypto != "26.460000" || inv.ExpiresAt != 2000001800 || inv.PayURL == "" {
		t.Fatalf("create: %+v %v", inv, err)
	}
	got, err := c.GetInvoice(ctx, cfg, "pr_9")
	if err != nil || got.Status != StatusConfirmed || got.PaidCrypto != "26.46" || got.Confirmations != 4 || got.RequiredConfirmations != 2 {
		t.Fatalf("get: %+v %v", got, err)
	}
	if err := c.Ping(ctx, cfg); err != nil {
		t.Fatalf("ping: %v", err)
	}
	if want := "GET /api/v1/payment-requests?limit=1"; seen[len(seen)-1] != want {
		t.Fatalf("ping path %q", seen[len(seen)-1])
	}
	err = c.Ping(ctx, Config{BaseURL: srv.URL, APIKey: "wrong-key-value"})
	if err == nil || !strings.Contains(err.Error(), "401") || strings.Contains(err.Error(), "wrong-key-value") {
		t.Fatalf("bad key: %v", err)
	}
	if err := c.Ping(ctx, Config{BaseURL: "http://plain.example.com", APIKey: key}); err == nil {
		t.Fatal("plain http accepted")
	}
}

func TestNormalizeStatus(t *testing.T) {
	for in, want := range map[string]string{"created": StatusPending, "paid_unconfirmed": StatusConfirming, "COMPLETED": StatusConfirmed,
		"partially_paid": StatusUnderpaid, "expired": StatusExpired, "canceled": StatusFailed, "weird": StatusPending} {
		if got := NormalizeStatus(in); got != want {
			t.Errorf("%s -> %s, want %s", in, got, want)
		}
	}
}
