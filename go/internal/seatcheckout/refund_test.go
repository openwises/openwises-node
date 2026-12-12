package seatcheckout

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestCreateRefundHTTP(t *testing.T) {
	var got []string
	status := http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		form, _ := url.ParseQuery(string(raw))
		got = append(got, r.Method+" "+r.URL.Path+" "+r.Header.Get("Idempotency-Key")+" "+form.Get("payment_intent")+" "+form.Get("amount")+" "+form.Get("metadata[openwises_kind]"))
		w.WriteHeader(status)
		switch status {
		case http.StatusOK:
			_, _ = w.Write([]byte(`{"id":"re_123abc","status":"succeeded"}`))
		case http.StatusForbidden:
			_, _ = w.Write([]byte(`{"error":{"type":"invalid_request_error","code":"more_permissions_required"}}`))
		}
	}))
	defer srv.Close()
	h := HTTPClient{Endpoint: srv.URL}
	p := RefundParams{PaymentIntent: "pi_abc", Amount: 1930, IdempotencyKey: "openwises-deducted-refund-in_a", Metadata: [][2]string{{MetaKind, "deducted_refund"}}}
	id, err := h.CreateRefund(context.Background(), "rk_test_x", p)
	if err != nil || id != "re_123abc" || got[0] != "POST /v1/refunds openwises-deducted-refund-in_a pi_abc 1930 deducted_refund" {
		t.Fatalf("ok %q %v %v", id, err, got)
	}
	status = http.StatusInternalServerError
	if _, err := h.CreateRefund(context.Background(), "rk_test_x", p); !errors.Is(err, ErrRefundUncertain) {
		t.Fatalf("500 %v", err)
	}
	status = http.StatusForbidden
	if _, err := h.CreateRefund(context.Background(), "rk_test_x", p); err == nil || errors.Is(err, ErrRefundUncertain) || !strings.Contains(err.Error(), "more_permissions_required") {
		t.Fatalf("403 %v", err)
	}
	if _, err := h.CreateRefund(context.Background(), "rk_test_x", RefundParams{PaymentIntent: "ch_x", Amount: 1, IdempotencyKey: "k"}); err == nil {
		t.Fatal("bad pi accepted")
	}
	if len(got) != 3 {
		t.Fatalf("calls %v", got)
	}
}
