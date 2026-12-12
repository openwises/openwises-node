package licensing_test

// Central marketplace phase 1 over the real /instance/v1/orders handler:
// the market announcement, holding main-site seats from polls that did
// not announce, the per-seat key-link secret in deliveries, and that the
// wire has no place for an API key.

import (
	"strings"
	"testing"
)

func (w *ordersWorld) seedMarketSeat(t *testing.T, seat, buyer, secret string) {
	t.Helper()
	w.seedSeat(t, seat, "instance-A", buyer)
	if _, err := w.db.Exec(`INSERT INTO seat_market(seat_ref,customer_id,instance_id,buyer_ref,reveal_secret,created) VALUES(?,'cust-1','instance-A',?,?,1)`,
		seat, buyer, secret); err != nil {
		t.Fatal(err)
	}
}

func marketPoll(endpoint string, acks ...map[string]any) map[string]any {
	body := ordersPoll("instance-A", acks...)
	body["market"] = map[string]any{"endpoint": endpoint}
	return body
}

func TestOrdersMarketDelivery(t *testing.T) {
	w := newOrdersWorld(t)
	secret := strings.Repeat("ab", 32)
	w.seedSeat(t, refOf(100), "instance-A", "17")
	w.seedMarketSeat(t, refOf(300), "cb_0123456789abcdef01234567", secret)
	w.seedDelivery(t, refOf(1), refOf(100), "instance-A", "grant", 1)
	w.seedDelivery(t, refOf(2), refOf(300), "instance-A", "grant", 2)

	// An agent that did not announce market support never sees the
	// main-site seat (older agents reject unknown order keys).
	code, out := w.post(t, "/instance/v1/orders", ordersPoll("instance-A"), true)
	if code != 200 {
		t.Fatalf("plain poll: %d %v", code, out)
	}
	if refs := orderRefs(t, out); len(refs) != 1 || refs[0] != refOf(1) {
		t.Fatalf("plain poll delivered %v", refs)
	}
	for _, o := range out["orders"].([]any) {
		if _, has := o.(map[string]any)["market"]; has {
			t.Fatal("market key sent to a plain poll")
		}
	}
	var n int
	_ = w.db.QueryRow(`SELECT count(*) FROM instance_market`).Scan(&n)
	if n != 0 {
		t.Fatal("plain poll recorded a market announcement")
	}

	// Announcing: both deliveries, the market one carries the secret.
	code, out = w.post(t, "/instance/v1/orders", marketPoll("https://gw.node-a.example.com"), true)
	if code != 200 {
		t.Fatalf("market poll: %d %v", code, out)
	}
	refs := orderRefs(t, out)
	if len(refs) != 2 {
		t.Fatalf("market poll delivered %v", refs)
	}
	for _, raw := range out["orders"].([]any) {
		o := raw.(map[string]any)
		m, has := o["market"].(map[string]any)
		switch o["seat_ref"] {
		case refOf(300):
			if !has || m["secret"] != secret || len(m) != 1 || o["buyer_ref"] != "cb_0123456789abcdef01234567" {
				t.Fatalf("market order %v", o)
			}
		default:
			if has {
				t.Fatalf("plain seat got market key: %v", o)
			}
		}
	}
	var ep string
	if err := w.db.QueryRow(`SELECT endpoint FROM instance_market WHERE instance_id='instance-A'`).Scan(&ep); err != nil || ep != "https://gw.node-a.example.com" {
		t.Fatalf("instance_market %q %v", ep, err)
	}

	// Main-site buyer cancel through the instance channel (pseudonymous
	// buyer ref) still works with the shared rule.
	body := marketPoll("https://gw.node-a.example.com", ack(refOf(1), "applied"), ack(refOf(2), "applied"))
	body["cancels"] = []any{cancelReq(refOf(300), "cb_0123456789abcdef01234567")}
	if code, out = w.post(t, "/instance/v1/orders", body, true); code != 200 || len(out["cancels"].([]any)) != 1 || len(out["acked"].([]any)) != 2 {
		t.Fatalf("cancel+ack: %d %v", code, out)
	}
	var pending string
	_ = w.db.QueryRow(`SELECT pending_action FROM seat_subscriptions WHERE seat_ref=?`, refOf(300)).Scan(&pending)
	if pending != "cancel_at_period_end" && pending != "" {
		t.Fatalf("pending %q", pending)
	}

	// Shapes: a bad endpoint, an extra market key, or any attempt to
	// carry a key value back to the centre is refused.
	for name, b := range map[string]map[string]any{
		"http endpoint":  marketPoll("http://gw.example.com"),
		"query endpoint": marketPoll("https://gw.example.com/?k=1"),
		"creds endpoint": marketPoll("https://u:p@gw.example.com"),
		"extra key": func() map[string]any {
			x := ordersPoll("instance-A")
			x["market"] = map[string]any{"endpoint": "https://gw.example.com", "api_key": "sk-should-never-travel"}
			return x
		}(),
		"key in ack": func() map[string]any {
			x := ordersPoll("instance-A")
			x["acks"] = []any{map[string]any{"order_ref": refOf(9), "state": "applied", "api_key": "sk-should-never-travel"}}
			return x
		}(),
	} {
		if code, out := w.post(t, "/instance/v1/orders", b, true); code != 400 || out["error"] != "invalid_request" {
			t.Errorf("%s: %d %v", name, code, out)
		}
	}
}
