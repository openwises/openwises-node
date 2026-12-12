package connectivity

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
)

const testOrderRef = "sco_0123456789abcdef0123456789abcdef"

const testSeatRef = "sco_fedcba9876543210fedcba9876543210"

const testOrderJSON = `{"buyer_ref":"17","currency":"USD","kind":"grant","offer_id":2,"order_ref":"` + testOrderRef + `","paid_at":1762800000,"period":"month","period_end":1765392000,"plan_id":2,"price_minor":2250,"seat_ref":"` + testSeatRef + `","seats":1}`

// Issue #39 phase B: ExchangeOrders posts acks with the DPoP-bound
// access token on OrdersPath and validates the reply strictly.
func TestExchangeOrdersWire(t *testing.T) {
	creds := newTestCreds(t)
	setReadyExpiring(t, creds)
	var got map[string]any
	var auth, proof string
	tr := newTestTransport(t, creds, roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path != OrdersPath || r.Method != http.MethodPost {
			t.Fatalf("unexpected %s %s", r.Method, r.URL.Path)
		}
		auth, proof = r.Header.Get("Authorization"), r.Header.Get("DPoP")
		raw, _ := io.ReadAll(r.Body)
		if err := json.Unmarshal(raw, &got); err != nil {
			t.Fatal(err)
		}
		return jsonResp(200, `{"acked":["`+testOrderRef+`"],"cancels":["`+testSeatRef+`"],"checkout":{"available":true,"url":"https://openwises.com/seat-checkout"},"orders":[`+testOrderJSON+`]}`), nil
	}))
	reply, err := tr.ExchangeOrders(context.Background(), []OrderAck{{Ref: testOrderRef, State: "revoked"}}, []OrderCancel{{SeatRef: testSeatRef, BuyerRef: "17"}})
	if err != nil {
		t.Fatal(err)
	}
	if auth != "DPoP wi_at_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" || proof == "" {
		t.Fatalf("headers %q %q", auth, proof)
	}
	var claims map[string]any
	_ = json.Unmarshal([]byte(b64Segment(t, proof, 1)), &claims)
	if claims["htu"] != testOrigin+OrdersPath || claims["ath"] == nil {
		t.Fatalf("proof claims %v", claims)
	}
	acks, _ := got["acks"].([]any)
	cancels, _ := got["cancels"].([]any)
	if len(cancels) != 1 || cancels[0].(map[string]any)["seat_ref"] != testSeatRef || cancels[0].(map[string]any)["buyer_ref"] != "17" {
		t.Fatalf("cancels %v", got["cancels"])
	}
	if len(got) != 4 || got["instance_id"] != testBinding().InstanceID || len(acks) != 1 ||
		acks[0].(map[string]any)["order_ref"] != testOrderRef || acks[0].(map[string]any)["state"] != "revoked" {
		t.Fatalf("body %v", got)
	}
	if !reply.Available || reply.URL != "https://openwises.com/seat-checkout" || len(reply.Acked) != 1 || len(reply.Orders) != 1 || len(reply.Cancels) != 1 ||
		reply.InstanceID != testBinding().InstanceID {
		t.Fatalf("reply %+v", reply)
	}
	o := reply.Orders[0]
	if o.OrderRef != testOrderRef || o.BuyerRef != "17" || o.PriceMinor != 2250 || o.Currency != "USD" || o.Period != "month" || o.PaidAt != 1762800000 ||
		o.Kind != "grant" || o.SeatRef != testSeatRef || o.PeriodEnd != 1765392000 {
		t.Fatalf("order %+v", o)
	}
}

func TestExchangeOrdersRefusals(t *testing.T) {
	ctx := context.Background()
	ok := `"cancels":[],"checkout":{"available":false,"url":""}`
	for name, body := range map[string]string{
		"extra key":       `{"acked":[],` + ok + `,"orders":[],"x":1}`,
		"missing orders":  `{"acked":[],` + ok + `}`,
		"foreign ack":     `{"acked":["sco_ffffffffffffffffffffffffffffffff"],` + ok + `,"orders":[]}`,
		"checkout extra":  `{"acked":[],"cancels":[],"checkout":{"available":false,"url":"","x":1},"orders":[]}`,
		"http checkout":   `{"acked":[],"cancels":[],"checkout":{"available":true,"url":"http://x"},"orders":[]}`,
		"no cancels key":  `{"acked":[],"checkout":{"available":false,"url":""},"orders":[]}`,
		"foreign cancel":  `{"acked":[],"cancels":["` + testSeatRef + `"],"checkout":{"available":false,"url":""},"orders":[]}`,
		"bad kind":        `{"acked":[],` + ok + `,"orders":[` + strings.Replace(testOrderJSON, `"grant"`, `"upgrade"`, 1) + `]}`,
		"old 9-key order": `{"acked":[],` + ok + `,"orders":[{"buyer_ref":"17","currency":"USD","offer_id":2,"order_ref":"` + testOrderRef + `","paid_at":1,"period":"month","plan_id":2,"price_minor":2250,"seats":1}]}`,
		"order extra key": `{"acked":[],` + ok + `,"orders":[` + strings.Replace(testOrderJSON, `"seats":1`, `"seats":1,"email":"a@b"`, 1) + `]}`,
		"bad ref":         `{"acked":[],` + ok + `,"orders":[` + strings.Replace(testOrderJSON, testOrderRef, "sco_1", 1) + `]}`,
		"float price":     `{"acked":[],` + ok + `,"orders":[` + strings.Replace(testOrderJSON, `2250`, `22.5`, 1) + `]}`,
		"bad buyer":       `{"acked":[],` + ok + `,"orders":[` + strings.Replace(testOrderJSON, `"17"`, `"a b"`, 1) + `]}`,
	} {
		creds := newTestCreds(t)
		setReadyExpiring(t, creds)
		tr := newTestTransport(t, creds, roundTripFunc(func(*http.Request) (*http.Response, error) { return jsonResp(200, body), nil }))
		if _, err := tr.ExchangeOrders(ctx, nil, nil); !errors.Is(err, ErrCredentials) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Invalid acks are refused before anything is sent.
	creds := newTestCreds(t)
	setReadyExpiring(t, creds)
	tr := newTestTransport(t, creds, roundTripFunc(func(*http.Request) (*http.Response, error) {
		t.Fatal("request sent")
		return nil, nil
	}))
	for _, acks := range [][]OrderAck{{{Ref: "x", State: "applied"}}, {{Ref: testOrderRef, State: "granted"}},
		{{Ref: testOrderRef, State: "applied"}, {Ref: testOrderRef, State: "applied"}}} {
		if _, err := tr.ExchangeOrders(ctx, acks, nil); !errors.Is(err, ErrCredentials) {
			t.Errorf("acks %v: %v", acks, err)
		}
	}
	if _, err := tr.ExchangeOrders(ctx, nil, []OrderCancel{{SeatRef: testSeatRef, BuyerRef: "a b"}}); !errors.Is(err, ErrCredentials) {
		t.Errorf("bad cancel sent: %v", err)
	}
	// A centre without the endpoint (404) is an error.
	creds = newTestCreds(t)
	setReadyExpiring(t, creds)
	tr = newTestTransport(t, creds, roundTripFunc(func(*http.Request) (*http.Response, error) {
		return jsonResp(404, `{"error":"not_found"}`), nil
	}))
	var se *StatusError
	if _, err := tr.ExchangeOrders(ctx, nil, nil); !errors.As(err, &se) || se.Status != 404 {
		t.Fatalf("404: %v", err)
	}
}

// #39 follow-up: deliveries of a 6-month seat are accepted.
func TestExchangeOrdersHalfYear(t *testing.T) {
	creds := newTestCreds(t)
	setReadyExpiring(t, creds)
	body := `{"acked":[],"cancels":[],"checkout":{"available":false,"url":""},"orders":[` + strings.Replace(testOrderJSON, `"month"`, `"half_year"`, 1) + `]}`
	tr := newTestTransport(t, creds, roundTripFunc(func(*http.Request) (*http.Response, error) { return jsonResp(200, body), nil }))
	reply, err := tr.ExchangeOrders(context.Background(), nil, nil)
	if err != nil || len(reply.Orders) != 1 || reply.Orders[0].Period != "half_year" {
		t.Fatalf("%+v %v", reply, err)
	}
	if ValidPeriod("week") || !ValidPeriod("month") || !ValidPeriod("year") {
		t.Fatal("periods")
	}
}
