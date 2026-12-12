package paymentprotocol

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"openwises/platform/internal/legacybrand"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func outcome(value any, err error) Object {
	if err != nil {
		return Object{"ok": false, "error_type": ErrorKind(err), "error": err.Error()}
	}
	return Object{"ok": true, "value": value}
}
func num(v int) json.Number { return json.Number(strconv.Itoa(v)) }
func same(a, b any) bool {
	x, e := CanonicalNOW(a)
	y, f := CanonicalNOW(b)
	return e == nil && f == nil && x == y
}

func TestPythonGolden(t *testing.T) {
	raw, e := legacybrand.ReadFixture("../../fixtures/paymentprotocol/golden.json")
	if e != nil {
		t.Fatal(e)
	}
	all, e := decodeJSON(raw, true)
	if e != nil {
		t.Fatal(e)
	}
	cases := array(asObject(all)["cases"])
	if len(cases) != 191 {
		t.Fatal("source oracle count changed")
	}
	for _, value := range cases {
		c := asObject(value)
		id := pyString(c["id"])
		t.Run(id, func(t *testing.T) {
			in := asObject(c["input"])
			trace := []any{}
			var value any
			var err error
			api := func(provider, method, path string, data Object, idempotency string) (Object, error) {
				trace = append(trace, Object{"call": "api", "provider": provider, "method": method, "path": path, "data": clone(data), "idempotency": idempotency})
				if pyString(c["group"]) == "checkout" {
					if truthy(in["api_error"]) {
						return nil, sourceError("OSError", pyString(in["api_error"]))
					}
					return clone(in["response"]).(Object), nil
				}
				responses := asObject(in["responses"])
				response, ok := responses[path]
				if !ok {
					return nil, sourceError("AssertionError", "Unconfigured synthetic API path")
				}
				if msg := asObject(response)["__error__"]; msg != nil {
					return nil, sourceError("OSError", pyString(msg))
				}
				return clone(response).(Object), nil
			}
			switch pyString(c["group"]) {
			case "canonical_now":
				value, err = CanonicalRaw([]byte(pyString(in["raw_json"])))
			case "safe_ref":
				value, err = SafeRef(in["value"])
			case "context_hash":
				args := array(in["args"])
				value, err = OrderContextHash(pyString(args[0]), args[1], pyString(args[2]), args[3])
			case "stripe_signature":
				body, _ := base64.StdEncoding.DecodeString(pyString(in["body_b64"]))
				clock, _ := strconv.ParseFloat(pyString(in["clock"]), 64)
				err = StripeSignature(body, pyString(in["header"]), pyString(in["secret"]), clock)
			case "checkout":
				opts := asObject(in["kwargs"])
				var ref, url string
				ref, url, err = CreateCheckout(pyString(in["provider"]), asObject(in["order"]), pyString(in["base"]), api, CheckoutOptions{ReturnPath: pyString(get(opts, "return_path", "")), WebhookPath: pyString(get(opts, "webhook_path", ""))})
				if err == nil {
					value = []any{ref, url}
				}
			case "webhook":
				ports := Ports{API: api}
				ports.Lookup = func(id, provider string) (Object, error) {
					trace = append(trace, Object{"call": "lookup", "id": id, "provider": provider})
					o, ok := asObject(in["orders"])[id]
					if !ok {
						return nil, paymentError("Synthetic order missing")
					}
					return clone(o).(Object), nil
				}
				ports.Settle = func(order Object, args []any, kwargs Object) (any, error) {
					trace = append(trace, Object{"call": "settle", "order": clone(order), "args": clone(args), "kwargs": clone(kwargs)})
					if in["callback_error"] == "settle" {
						return nil, sourceError("OSError", "synthetic owner commit unknown")
					}
					return "settle_observed", nil
				}
				ports.SubscriptionUpdate = func(id string, order, sub Object) error {
					trace = append(trace, Object{"call": "subscription_update", "id": id, "order": clone(order), "subscription": clone(sub)})
					if in["callback_error"] == "subscription_update" {
						return sourceError("OSError", "synthetic update commit unknown")
					}
					return nil
				}
				if truthy(in["refund_enabled"]) {
					ports.Refund = func(order Object, reason string) (any, error) {
						trace = append(trace, Object{"call": "refund", "order": clone(order), "reason": reason})
						if in["callback_error"] == "refund" {
							return nil, sourceError("OSError", "synthetic refund commit unknown")
						}
						return "refund_observed", nil
					}
				}
				body, _ := base64.StdEncoding.DecodeString(pyString(in["body_b64"]))
				clock, _ := strconv.ParseFloat(pyString(in["clock"]), 64)
				value, err = VerifyWebhook(pyString(in["provider"]), body, pyString(in["signature"]), NewConfig(asObject(in["config"])), ports, clock)
			case "api_request":
				rt := roundTripFunc(func(req *http.Request) (*http.Response, error) {
					// Prefix records the actual fixed client policy, independently pinned below.
					if len(trace) == 0 {
						trace = append(trace, Object{"call": "http_client", "options": Object{"timeout": num(15), "trust_env": false, "follow_redirects": false}})
					}
					var b []byte
					if req.Body != nil {
						b, _ = io.ReadAll(req.Body)
					}
					hs := Object{}
					for _, k := range []string{"authorization", "stripe-account", "idempotency-key", "x-api-key", "content-type"} {
						if v := req.Header.Get(k); v != "" {
							hs[k] = v
						}
					}
					trace = append(trace, Object{"call": "http", "method": req.Method, "url": req.URL.String(), "headers": hs, "body_b64": base64.StdEncoding.EncodeToString(b)})
					if truthy(in["transport_error"]) {
						return nil, fmt.Errorf("synthetic accepted then timeout")
					}
					status := 200
					if n, ok := integer(in["status"]); ok {
						status = int(n.Int64())
					}
					body, _ := CanonicalNOW(get(in, "response", Object{}))
					return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header), Request: req}, nil
				})
				value, err = APIRequest(pyString(in["provider"]), pyString(in["method"]), pyString(in["path"]), NewConfig(asObject(in["config"])), asOptionalObject(in["data"]), pyString(get(in, "idempotency", "")), rt)
			default:
				t.Fatal("unknown oracle group")
			}
			got := outcome(value, err)
			if id == "web_raw_07" { // Original signed ignored NaN remains untouched in source oracle.
				if err == nil || ErrorKind(err) != "PaymentError" || err.Error() != "Invalid callback JSON" || len(trace) != 0 {
					t.Fatalf("strict-raw policy delta not isolated: %#v", got)
				}
				if !same(c["output"], Object{"ok": true, "value": "ignored"}) {
					t.Fatal("original NaN source observation changed")
				}
				return
			}
			if !same(got, c["output"]) {
				a, _ := CanonicalNOW(got)
				b, _ := CanonicalNOW(c["output"])
				t.Errorf("outcome got %s want %s", a, b)
			}
			if !same(trace, c["trace"]) {
				a, _ := CanonicalNOW(trace)
				b, _ := CanonicalNOW(c["trace"])
				t.Errorf("ordered trace got %s want %s", a, b)
			}
		})
	}
}
func asOptionalObject(v any) Object {
	if v == nil {
		return nil
	}
	return asObject(v)
}
func TestClientAndMissingPorts(t *testing.T) {
	rt := roundTripFunc(func(*http.Request) (*http.Response, error) { t.Fatal("unexpected transport call"); return nil, nil })
	client := newProtocolClient(rt)
	if client.Timeout != 15*time.Second || client.Transport == nil || client.CheckRedirect(&http.Request{}, nil) != http.ErrUseLastResponse {
		t.Fatal("HTTP policy drift")
	}
	if _, err := APIRequest("stripe", "POST", "checkout/sessions", NewConfig(Object{"api_key": "synthetic"}), Object{}, "order", nil); err == nil {
		t.Fatal("default network transport was allowed")
	}
	if _, _, err := CreateCheckout("stripe", Object{"kind": "once", "id": "o", "currency": "usd", "amount": num(1), "plan_name": "x"}, "https://shop.example.invalid", nil, CheckoutOptions{}); err == nil {
		t.Fatal("nil API succeeded")
	}
	if _, err := settle(Ports{}, Object{}, nil, Object{}); err == nil {
		t.Fatal("nil owner callback succeeded")
	}
}
func TestSnapshotAndStrictJSON(t *testing.T) {
	giant := strings.Repeat("9", 200)
	ref, err := SafeRef(json.Number(giant))
	if err != nil || ref != giant {
		t.Fatal("arbitrary integer reference changed")
	}
	original := Object{"webhook_secret": "synthetic", "nested": Object{"test": true}}
	cfg := NewConfig(original)
	original["webhook_secret"] = "changed"
	asObject(original["nested"])["test"] = false
	if cfg.get("webhook_secret") != "synthetic" || asObject(cfg.get("nested"))["test"] != true {
		t.Fatal("caller mutation changed frozen config")
	}
	v := cfg.object()
	v["webhook_secret"] = "again"
	if cfg.get("webhook_secret") != "synthetic" {
		t.Fatal("returned copy changed config")
	}
	for _, raw := range []string{`{"a":1,"a":2}`, `{"a":NaN}`, `{"a":Infinity}`, `{} []`} {
		if _, e := decodeJSON([]byte(raw), true); e == nil {
			t.Fatalf("strict raw accepted %s", raw)
		}
	}
	a, e := decodeJSON([]byte(`"\ud800"`), true)
	if e != nil {
		t.Fatal(e)
	}
	got, e := CanonicalNOW(a)
	if e != nil || !bytes.Equal([]byte(got), []byte{'"', 0xed, 0xa0, 0x80, '"'}) {
		t.Fatal("surrogate codepoint changed")
	}
	if reflect.DeepEqual(cfg.object(), original) {
		t.Fatal("config was not independent")
	}
}

// Real subscription binding must not coerce remote numeric strings to numbers.
func TestNumericBindingDoesNotCoerceStrings(t *testing.T) {
	for _, field := range []string{"quantity", "unit_amount"} {
		t.Run(field, func(t *testing.T) {
			body := []byte(`{"livemode":false,"type":"invoice.paid","data":{"object":{"id":"in_test"}}}`)
			stamp := "1800000000"
			mac := hmac.New(sha256.New, []byte("synthetic"))
			mac.Write(append([]byte(stamp+"."), body...))
			sig := "t=" + stamp + ",v1=" + hex.EncodeToString(mac.Sum(nil))
			order := Object{"id": "order", "kind": "subscription", "provider_ref": "cs_test", "amount": num(1000), "currency": "usd", "interval": "month", "interval_count": num(1)}
			price := Object{"unit_amount": num(1000), "currency": "usd", "recurring": Object{"interval": "month", "interval_count": num(1)}}
			item := Object{"quantity": num(1), "price": price}
			if field == "quantity" {
				item[field] = "1"
			} else {
				price[field] = "1000"
			}
			responses := map[string]Object{"invoices/in_test": {"subscription": "sub_test"}, "subscriptions/sub_test": {"metadata": Object{"local_order": "order"}, "items": Object{"data": []any{item}}}, "checkout/sessions/cs_test": {"subscription": "sub_test", "client_reference_id": "order"}}
			callbacks := 0
			ports := Ports{API: func(_, _, path string, _ Object, _ string) (Object, error) { return responses[path], nil }, Lookup: func(_, _ string) (Object, error) { return order, nil }, SubscriptionUpdate: func(_ string, _, _ Object) error { callbacks++; return nil }, Settle: func(_ Object, _ []any, _ Object) (any, error) { callbacks++; return nil, nil }}
			_, err := VerifyWebhook("stripe", body, sig, NewConfig(Object{"webhook_secret": "synthetic", "test": true}), ports, 1800000000)
			if err == nil || callbacks != 0 {
				t.Fatal("remote numeric string passed signed subscription binding")
			}
		})
	}
}
