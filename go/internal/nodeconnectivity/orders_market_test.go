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

// Central marketplace phase 1: the poll announces main-site selling and
// main-site deliveries carry the key-link secret; plain polls and
// orders are unchanged.
func TestExchangeOrdersMarket(t *testing.T) {
	secret := strings.Repeat("ab", 32)
	marketOrder := strings.Replace(testOrderJSON, `"buyer_ref":"17"`, `"buyer_ref":"cb_0123456789abcdef01234567"`, 1)
	marketOrder = strings.Replace(marketOrder, `"kind":"grant"`, `"kind":"grant","market":{"secret":"`+secret+`"}`, 1)
	creds := newTestCreds(t)
	setReadyExpiring(t, creds)
	var got map[string]any
	reply := `{"acked":[],"cancels":[],"checkout":{"available":true,"url":"https://openwises.com/seat-checkout"},"orders":[` + marketOrder + `]}`
	tr := newTestTransport(t, creds, roundTripFunc(func(r *http.Request) (*http.Response, error) {
		raw, _ := io.ReadAll(r.Body)
		got = nil
		_ = json.Unmarshal(raw, &got)
		return jsonResp(200, reply), nil
	}))
	out, err := tr.ExchangeOrdersMarket(context.Background(), nil, nil, "https://gw.node.example")
	if err != nil {
		t.Fatal(err)
	}
	m, _ := got["market"].(map[string]any)
	if len(got) != 5 || len(m) != 2 || m["endpoint"] != "https://gw.node.example" || m["manual"] != true {
		t.Fatalf("body %v", got)
	}
	if len(out.Orders) != 1 || out.Orders[0].Market == nil || out.Orders[0].Market.Secret != secret {
		t.Fatalf("orders %+v", out.Orders)
	}
	data, _ := json.Marshal(out.Orders[0])
	if !strings.Contains(string(data), `"market":{"secret":"`+secret+`"}`) {
		t.Fatalf("hand-off %s", data)
	}
	// A manually assigned seat: market.manual true reaches the hand-off.
	manualOrder := strings.Replace(marketOrder, `{"secret":"`+secret+`"}`, `{"manual":true,"secret":"`+secret+`"}`, 1)
	reply = `{"acked":[],"cancels":[],"checkout":{"available":false,"url":""},"orders":[` +
		strings.Replace(manualOrder, `"price_minor":2250`, `"price_minor":0`, 1) + `]}`
	out, err = tr.ExchangeOrdersMarket(context.Background(), nil, nil, "https://gw.node.example")
	if err != nil || len(out.Orders) != 1 || !out.Orders[0].Market.Manual {
		t.Fatalf("manual order %+v %v", out, err)
	}
	if data, _ := json.Marshal(out.Orders[0]); !strings.Contains(string(data), `"manual":true`) {
		t.Fatalf("manual hand-off %s", data)
	}
	for name, o := range map[string]string{
		"manual false":          strings.Replace(marketOrder, `{"secret":"`, `{"manual":false,"secret":"`, 1),
		"manual string":         strings.Replace(marketOrder, `{"secret":"`, `{"manual":"1","secret":"`, 1),
		"manual nonzero price":  manualOrder,
		"manual missing secret": strings.Replace(strings.Replace(manualOrder, `"price_minor":2250`, `"price_minor":0`, 1), `"secret":"`+secret+`"`, `"secret":""`, 1),
	} {
		reply = `{"acked":[],"cancels":[],"checkout":{"available":false,"url":""},"orders":[` + o + `]}`
		if _, err := tr.ExchangeOrdersMarket(context.Background(), nil, nil, "https://gw.node.example"); !errors.Is(err, ErrCredentials) {
			t.Errorf("%s: %v", name, err)
		}
	}
	reply = `{"acked":[],"cancels":[],"checkout":{"available":true,"url":"https://openwises.com/seat-checkout"},"orders":[` + marketOrder + `]}`
	// No endpoint: no market key in the poll (the old wire).
	if _, err := tr.ExchangeOrders(context.Background(), nil, nil); err != nil || len(got) != 4 || got["market"] != nil {
		t.Fatalf("plain poll %v %v", got, err)
	}
	// Plain orders marshal without a market key (unchanged hand-off).
	reply = `{"acked":[],"cancels":[],"checkout":{"available":false,"url":""},"orders":[` + testOrderJSON + `]}`
	out, err = tr.ExchangeOrders(context.Background(), nil, nil)
	if err != nil || out.Orders[0].Market != nil {
		t.Fatalf("plain order %+v %v", out, err)
	}
	if data, _ := json.Marshal(out.Orders[0]); strings.Contains(string(data), "market") {
		t.Fatalf("plain hand-off %s", data)
	}
	// Refusals: bad endpoint (not sent), bad market shapes.
	if _, err := tr.ExchangeOrdersMarket(context.Background(), nil, nil, "http://gw.node.example"); !errors.Is(err, ErrCredentials) {
		t.Fatalf("http endpoint: %v", err)
	}
	for name, o := range map[string]string{
		"short secret": strings.Replace(marketOrder, secret, "abcd", 1),
		"extra":        strings.Replace(marketOrder, `"secret":`, `"api_key":"x","secret":`, 1),
		"not object":   strings.Replace(marketOrder, `{"secret":"`+secret+`"}`, `"x"`, 1),
	} {
		reply = `{"acked":[],"cancels":[],"checkout":{"available":false,"url":""},"orders":[` + o + `]}`
		if _, err := tr.ExchangeOrdersMarket(context.Background(), nil, nil, "https://gw.node.example"); !errors.Is(err, ErrCredentials) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
