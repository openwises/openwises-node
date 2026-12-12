package paymentprotocol

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

type boundedProbeBody struct {
	left, read int
	closed     bool
}

func (b *boundedProbeBody) Read(p []byte) (int, error) {
	if b.left == 0 {
		return 0, io.EOF
	}
	n := len(p)
	if n > b.left {
		n = b.left
	}
	for i := 0; i < n; i++ {
		p[i] = ' '
	}
	b.left -= n
	b.read += n
	return n, nil
}
func (b *boundedProbeBody) Close() error { b.closed = true; return nil }

func TestProviderOversizeIsBoundedOneAttemptUncertain(t *testing.T) {
	body := &boundedProbeBody{left: 4 * maxProviderResponseBytes}
	calls := 0
	rt := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.GetBody != nil {
			t.Fatal("mutating request carries replay body")
		}
		return &http.Response{StatusCode: 200, Body: body, Header: make(http.Header), Request: r}, nil
	})
	_, err := APIRequest("stripe", "POST", "checkout/sessions", NewConfig(Object{"api_key": "sk_test_synthetic"}), Object{"mode": "payment"}, "synthetic-order", rt)
	if err == nil || err.Error() != uncertainRequest {
		t.Fatalf("wrong refusal: %v", err)
	}
	if calls != 1 || !body.closed || body.read > maxProviderResponseBytes+1 {
		t.Fatalf("unbounded or replayed: calls=%d read=%d closed=%v", calls, body.read, body.closed)
	}
}

func TestProviderResponseAtBoundRemainsSupported(t *testing.T) {
	payload := `{"id":"synthetic"}`
	raw := payload + strings.Repeat(" ", maxProviderResponseBytes-len(payload))
	rt := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(raw)), Header: make(http.Header), Request: r}, nil
	})
	out, err := APIRequest("stripe", "GET", "checkout/sessions/synthetic", NewConfig(Object{"api_key": "sk_test_synthetic"}), nil, "", rt)
	if err != nil || out["id"] != "synthetic" {
		t.Fatalf("bounded valid response refused: %v", err)
	}
}
