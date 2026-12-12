package connectivity

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
)

// Agent for node 1.0.27: a revoke delivery may carry refunded (bool); old
// deliveries without it still pass; refunded on a grant, or not a bool, is
// refused. The hand-off object carries it to the instance (omitted when false).
func TestExchangeOrdersRefundedFlag(t *testing.T) {
	revoke := strings.Replace(testOrderJSON, `"grant"`, `"revoke"`, 1)
	wrap := func(o string) string {
		return `{"acked":[],"cancels":[],"checkout":{"available":false,"url":""},"orders":[` + o + `]}`
	}
	get := func(body string) (*OrdersReply, error) {
		creds := newTestCreds(t)
		setReadyExpiring(t, creds)
		tr := newTestTransport(t, creds, roundTripFunc(func(*http.Request) (*http.Response, error) { return jsonResp(200, body), nil }))
		return tr.ExchangeOrders(context.Background(), nil, nil)
	}
	for _, tc := range []struct {
		name, order string
		want        bool
	}{
		{"old revoke", revoke, false},
		{"refunded", strings.Replace(revoke, `"seats":1`, `"seats":1,"refunded":true`, 1), true},
		{"ended", strings.Replace(revoke, `"seats":1`, `"seats":1,"refunded":false`, 1), false},
	} {
		reply, err := get(wrap(tc.order))
		if err != nil || len(reply.Orders) != 1 || reply.Orders[0].Refunded != tc.want {
			t.Fatalf("%s: %+v %v", tc.name, reply, err)
		}
		raw, _ := json.Marshal(reply.Orders[0])
		if strings.Contains(string(raw), `"refunded"`) != tc.want {
			t.Fatalf("%s: hand-off %s", tc.name, raw)
		}
	}
	for name, o := range map[string]string{
		"refunded on grant": strings.Replace(testOrderJSON, `"seats":1`, `"seats":1,"refunded":true`, 1),
		"refunded string":   strings.Replace(revoke, `"seats":1`, `"seats":1,"refunded":"yes"`, 1),
	} {
		if _, err := get(wrap(o)); !errors.Is(err, ErrCredentials) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
