package seatcheckout

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseRequest(t *testing.T) {
	if r, err := ParseRequest("inst-1", "2", "17"); err != nil || r.OfferID != 2 || r.BuyerRef != "17" {
		t.Fatalf("%+v %v", r, err)
	}
	for _, c := range [][3]string{
		{"", "2", "17"}, {"inst 1", "2", "17"}, {"inst-1", "0", "17"}, {"inst-1", "02", "17"}, {"inst-1", "+2", "17"},
		{"inst-1", "2", ""}, {"inst-1", "2", "a/b"}, {"inst-1", "2", strings.Repeat("x", 65)}, {"inst-1", "9007199254740993", "1"},
	} {
		if _, err := ParseRequest(c[0], c[1], c[2]); err != ErrInvalid {
			t.Errorf("%v accepted", c)
		}
	}
}

func TestLoadKey(t *testing.T) {
	dir := t.TempDir()
	if _, ok := LoadKey(dir); ok {
		t.Fatal("absent key accepted")
	}
	path := filepath.Join(dir, KeyFile)
	for _, c := range []struct {
		body string
		mode os.FileMode
		ok   bool
	}{
		{"rk_live_0123456789abcdefXYZ\n", 0o600, true},
		{"sk_test_0123456789abcdef", 0o400, true},
		{"rk_live_0123456789abcdef", 0o640, false},
		{"pk_live_0123456789abcdef", 0o600, false},
		{"rk_live_short", 0o600, false},
		{"rk_live_0123456789 abcdef", 0o600, false},
	} {
		_ = os.Remove(path)
		if err := os.WriteFile(path, []byte(c.body), c.mode); err != nil {
			t.Fatal(err)
		}
		if _, ok := LoadKey(dir); ok != c.ok {
			t.Errorf("%q %o: ok=%v", c.body, c.mode, ok)
		}
	}
	_ = os.Remove(path)
	if err := os.Symlink("/etc/hostname", path); err == nil {
		if _, ok := LoadKey(dir); ok {
			t.Fatal("symlink accepted")
		}
	}
}

func TestHTTPClientWire(t *testing.T) {
	key := "rk_test_0123456789abcdefSECRET"
	var got url.Values
	var auth, idem string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/checkout/sessions" || r.Method != http.MethodPost {
			t.Errorf("%s %s", r.Method, r.URL.Path)
		}
		auth, idem = r.Header.Get("Authorization"), r.Header.Get("Idempotency-Key")
		raw, _ := io.ReadAll(r.Body)
		got, _ = url.ParseQuery(string(raw))
		if got.Get("line_items[0][price_data][unit_amount]") == "1" {
			w.WriteHeader(402)
			_, _ = w.Write([]byte(`{"error":{"type":"card_error","code":"x","message":"echo ` + key + `"}}`))
			return
		}
		_, _ = w.Write([]byte(`{"id":"cs_test_a1","url":"https://checkout.stripe.com/c/pay/cs_test_a1"}`))
	}))
	defer srv.Close()
	c := HTTPClient{Endpoint: srv.URL}
	p := SessionParams{OrderRef: "sco_" + strings.Repeat("a", 32), Mode: Mode, Interval: "year", Currency: "usd", UnitAmount: 2250,
		ProductName: "1 Seat", SuccessURL: "https://n.example.com/s", CancelURL: "https://n.example.com/c", ExpiresAt: 1800,
		Metadata: [][2]string{{MetaKind, KindSeat}, {MetaBuyer, "17"}}}
	s, err := c.CreateCheckoutSession(context.Background(), key, p)
	if err != nil || s.ID != "cs_test_a1" {
		t.Fatalf("%+v %v", s, err)
	}
	if auth != "Bearer "+key || idem != p.OrderRef {
		t.Fatalf("headers %q %q", auth, idem)
	}
	for k, v := range map[string]string{"mode": "subscription", "client_reference_id": p.OrderRef, "line_items[0][price_data][currency]": "usd",
		"line_items[0][price_data][recurring][interval]": "year", "metadata[openwises_kind]": "seat",
		"subscription_data[metadata][buyer_ref]": "17", "expires_at": "1800"} {
		if got.Get(k) != v {
			t.Errorf("%s=%q", k, got.Get(k))
		}
	}
	p.UnitAmount = 1
	_, err = c.CreateCheckoutSession(context.Background(), key, p)
	if err == nil || strings.Contains(err.Error(), key) || !strings.Contains(err.Error(), "card_error/x") {
		t.Fatalf("error %v", err)
	}
}

func TestParseOrders(t *testing.T) {
	ref := "sco_" + strings.Repeat("0", 32)
	ok := map[string]any{"schema_version": int64(1), "instance_id": "i", "acks": []any{map[string]any{"order_ref": ref, "state": "applied"}}}
	if r, err := ParseOrders(ok); err != nil || len(r.Acks) != 1 || r.Acks[0].State != "applied" {
		t.Fatalf("%+v %v", r, err)
	}
	many := []any{}
	for i := 0; i <= MaxAcks; i++ {
		many = append(many, map[string]any{"order_ref": "sco_" + strings.Repeat("0", 30) + string(rune('a'+i%26)) + string(rune('a'+i/26)), "state": "applied"})
	}
	for name, body := range map[string]map[string]any{
		"missing acks": {"schema_version": int64(1), "instance_id": "i", "x": []any{}},
		"too many":     {"schema_version": int64(1), "instance_id": "i", "acks": many},
		"ack extra":    {"schema_version": int64(1), "instance_id": "i", "acks": []any{map[string]any{"order_ref": ref, "state": "applied", "x": 1}}},
		"acks object":  {"schema_version": int64(1), "instance_id": "i", "acks": map[string]any{}},
	} {
		if _, err := ParseOrders(body); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestHTTPClientSubscriptionCalls(t *testing.T) {
	var seen []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		seen = append(seen, r.Method+" "+r.URL.Path+" "+string(raw)+" "+r.Header.Get("Authorization"))
		switch {
		case strings.HasSuffix(r.URL.Path, "/sub_gone12"):
			w.WriteHeader(404)
			_, _ = w.Write([]byte(`{"error":{"type":"invalid_request_error","code":"resource_missing"}}`))
		case strings.HasSuffix(r.URL.Path, "/sub_broken"):
			w.WriteHeader(500)
			_, _ = w.Write([]byte(`{"error":{"type":"api_error","code":""}}`))
		default:
			_, _ = w.Write([]byte(`{"id":"sub_x"}`))
		}
	}))
	defer srv.Close()
	c := HTTPClient{Endpoint: srv.URL}
	ctx := context.Background()
	key := "rk_test_0123456789abcdef"
	if err := c.SetCancelAtPeriodEnd(ctx, key, "sub_abc123"); err != nil {
		t.Fatal(err)
	}
	if err := c.CancelSubscription(ctx, key, "sub_abc123"); err != nil {
		t.Fatal(err)
	}
	if err := c.CancelSubscription(ctx, key, "sub_gone12"); err != nil {
		t.Fatalf("missing subscription: %v", err)
	}
	if err := c.SetCancelAtPeriodEnd(ctx, key, "sub_broken"); err == nil || strings.Contains(err.Error(), key) {
		t.Fatalf("500: %v", err)
	}
	if err := c.CancelSubscription(ctx, key, "../v1/charges"); err == nil {
		t.Fatal("path injection accepted")
	}
	if len(seen) != 4 || seen[0] != "POST /v1/subscriptions/sub_abc123 cancel_at_period_end=true Bearer "+key ||
		!strings.HasPrefix(seen[1], "DELETE /v1/subscriptions/sub_abc123 ") {
		t.Fatalf("calls %q", seen)
	}
}

func TestHalfYearRecurringForm(t *testing.T) {
	f := SessionParams{OrderRef: "sco_" + strings.Repeat("b", 32), Mode: Mode, Interval: "half_year", Currency: "usd", UnitAmount: 9900}.Form()
	if f.Get("line_items[0][price_data][recurring][interval]") != "month" || f.Get("line_items[0][price_data][recurring][interval_count]") != "6" {
		t.Fatalf("half_year: %v", f)
	}
	f = SessionParams{Mode: Mode, Interval: "month"}.Form()
	if f.Get("line_items[0][price_data][recurring][interval]") != "month" || f.Get("line_items[0][price_data][recurring][interval_count]") != "1" {
		t.Fatal("month changed")
	}
	f = SessionParams{Mode: Mode, Interval: "year"}.Form()
	if f.Get("line_items[0][price_data][recurring][interval]") != "year" || f.Get("line_items[0][price_data][recurring][interval_count]") != "1" {
		t.Fatal("year changed")
	}
}
