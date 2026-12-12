package seatcheckout

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestSetCustomerEmail(t *testing.T) {
	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got = r.URL.Path + "?" + string(b)
		_, _ = w.Write([]byte(`{"id":"cus_ABCDEF123"}`))
	}))
	defer srv.Close()
	h := HTTPClient{Endpoint: srv.URL}
	if err := h.SetCustomerEmail(context.Background(), "sk_test_x", "cus_ABCDEF123", "new@example.com"); err != nil || got != "/v1/customers/cus_ABCDEF123?email=new%40example.com" {
		t.Fatalf("%v %q", err, got)
	}
	if err := h.SetCustomerEmail(context.Background(), "sk_test_x", "bad/../x", "a@b.c"); err == nil {
		t.Fatal("bad customer id accepted")
	}
}
