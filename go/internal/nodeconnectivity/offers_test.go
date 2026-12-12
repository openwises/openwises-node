package connectivity

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"testing"
)

// Issue #8: ReportOffers posts the plan set with the DPoP-bound access
// token on OffersPath and requires the exact accepted count.
func TestReportOffersWire(t *testing.T) {
	creds := newTestCreds(t)
	setReadyExpiring(t, creds)
	var got map[string]any
	var auth, proof, ctype string
	tr := newTestTransport(t, creds, roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path != OffersPath || r.Method != http.MethodPost {
			t.Fatalf("unexpected %s %s", r.Method, r.URL.Path)
		}
		auth, proof, ctype = r.Header.Get("Authorization"), r.Header.Get("DPoP"), r.Header.Get("Content-Type")
		raw, _ := io.ReadAll(r.Body)
		if err := json.Unmarshal(raw, &got); err != nil {
			t.Fatal(err)
		}
		n := len(got["offers"].([]any))
		return jsonResp(200, `{"accepted":true,"count":`+string(rune('0'+n))+`}`), nil
	}))
	offer := map[string]any{"id": int64(2), "plan_id": int64(2), "name": "1 Seat", "name_zh": "1席位", "name_en": "1 Seat",
		"ai_category": "Claude · Codex", "seats": int64(1), "price_minor": int64(2250), "currency": "USD", "period": "month", "enabled": true}
	if err := tr.ReportOffers(context.Background(), []any{offer}); err != nil {
		t.Fatal(err)
	}
	if auth != "DPoP wi_at_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" || proof == "" || ctype != "application/json" {
		t.Fatalf("headers: %q %q %q", auth, proof, ctype)
	}
	var claims map[string]any
	_ = json.Unmarshal([]byte(b64Segment(t, proof, 1)), &claims)
	if claims["htu"] != testOrigin+OffersPath || claims["htm"] != "POST" || claims["ath"] == nil {
		t.Fatalf("proof claims %v", claims)
	}
	if len(got) != 3 || got["schema_version"] != float64(1) || got["instance_id"] != testBinding().InstanceID {
		t.Fatalf("body %v", got)
	}
	// nil sends [] (clears the centre's copy).
	if err := tr.ReportOffers(context.Background(), nil); err != nil || len(got["offers"].([]any)) != 0 {
		t.Fatalf("empty: %v %v", err, got)
	}
}

func TestReportOffersRefusals(t *testing.T) {
	ctx := context.Background()
	for name, body := range map[string]string{
		"wrong count":  `{"accepted":true,"count":5}`,
		"not accepted": `{"accepted":false,"count":0}`,
		"extra key":    `{"accepted":true,"count":0,"x":1}`,
	} {
		creds := newTestCreds(t)
		setReadyExpiring(t, creds)
		tr := newTestTransport(t, creds, roundTripFunc(func(*http.Request) (*http.Response, error) { return jsonResp(200, body), nil }))
		if err := tr.ReportOffers(ctx, []any{}); !errors.Is(err, ErrCredentials) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A centre without the endpoint (404) is an error, not a success.
	creds := newTestCreds(t)
	setReadyExpiring(t, creds)
	tr := newTestTransport(t, creds, roundTripFunc(func(*http.Request) (*http.Response, error) {
		return jsonResp(404, `{"error":"not_found"}`), nil
	}))
	var se *StatusError
	if err := tr.ReportOffers(ctx, []any{}); !errors.As(err, &se) || se.Status != 404 {
		t.Fatalf("404: %v", err)
	}
	// Not ready: nothing is sent.
	creds = newTestCreds(t)
	tr = newTestTransport(t, creds, roundTripFunc(func(*http.Request) (*http.Response, error) {
		t.Fatal("request sent without a ready record")
		return nil, nil
	}))
	if err := tr.ReportOffers(ctx, []any{}); !errors.Is(err, ErrCredentials) {
		t.Fatalf("not ready: %v", err)
	}
}
