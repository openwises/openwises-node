package licensing_test

// #39 phase B assembly + end-to-end: the real hubroutes
// /instance/v1/orders handler over the real InstanceService (synthetic
// SQLite, synthetic keys), and the whole centre path with a fake
// Stripe client: offers report -> checkout session -> signed-off
// webhook event -> payout ledger -> delivery poll -> ack -> refund.

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"openwises/platform/internal/hubroutes"
	"openwises/platform/internal/instanceoffers"
	"openwises/platform/internal/licensing"
	"openwises/platform/internal/payouts"
	"openwises/platform/internal/seatcheckout"
)

type ordersFake struct {
	calls     []seatcheckout.SessionParams
	periodEnd []string
	cancelled []string
}

func (f *ordersFake) CreateCheckoutSession(_ context.Context, _ string, p seatcheckout.SessionParams) (seatcheckout.Session, error) {
	f.calls = append(f.calls, p)
	n := len(f.calls)
	return seatcheckout.Session{ID: fmt.Sprintf("cs_e2e_%d", n), URL: fmt.Sprintf("https://checkout.stripe.com/c/pay/cs_e2e_%d", n)}, nil
}

func (f *ordersFake) SetCancelAtPeriodEnd(_ context.Context, _, id string) error {
	f.periodEnd = append(f.periodEnd, id)
	return nil
}

func (f *ordersFake) CancelSubscription(_ context.Context, _, id string) error {
	f.cancelled = append(f.cancelled, id)
	return nil
}

type ordersWorld struct {
	env  *licensing.OrdersEnv
	db   *sql.DB
	rt   *hubroutes.Runtime
	svc  *seatcheckout.Service
	fake *ordersFake
	root string
}

func newOrdersWorld(t *testing.T) *ordersWorld {
	t.Helper()
	env := licensing.NewOrdersEnv(t)
	db, err := env.DB()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	now := env.Now()
	stmts := append(append(append(append([]string{}, instanceoffers.Schema...), seatcheckout.Schema...), payouts.Schema...),
		`CREATE TABLE IF NOT EXISTS auth_audit(actor TEXT,action TEXT,at INTEGER)`,
		`CREATE TABLE IF NOT EXISTS stripe_events(id TEXT PRIMARY KEY,type TEXT,session TEXT,uid TEXT,amount INTEGER,currency TEXT,result TEXT,received INTEGER)`,
		`CREATE TABLE IF NOT EXISTS accounts(id TEXT PRIMARY KEY,email TEXT)`,
		licensing.AuthoritySchema,
		`CREATE TABLE IF NOT EXISTS instance_directory_links(instance_id TEXT PRIMARY KEY,site_id TEXT UNIQUE NOT NULL,owner_id TEXT NOT NULL,operation TEXT NOT NULL)`,
		`CREATE TABLE IF NOT EXISTS partner_sites(id TEXT PRIMARY KEY,domain TEXT UNIQUE NOT NULL)`,
	)
	for _, q := range stmts {
		if _, err := db.Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO accounts VALUES(?,'owner@example.com')`, []any{env.Owner}},
		{`INSERT INTO license_authority_bindings VALUES('instance-A',?,'order-A','license-A',3,?,'active')`, []any{env.Owner, now + 30*86400}},
		{`INSERT INTO instance_directory_links VALUES('instance-A','site-A',?,'op')`, []any{env.Owner}},
		{`INSERT INTO partner_sites VALUES('site-A','node-a.example.com')`, nil},
		{`UPDATE instance_registrations SET last_issued_at=? WHERE instance_id='instance-A'`, []any{now - 30}},
	} {
		if _, err := db.Exec(q.sql, q.args...); err != nil {
			t.Fatalf("%s: %v", q.sql, err)
		}
	}
	root := t.TempDir()
	run := func(write bool, fn func(*sql.Conn) error) error {
		ctx := context.Background()
		c, err := db.Conn(ctx)
		if err != nil {
			return err
		}
		defer c.Close()
		begin := "BEGIN"
		if write {
			begin = "BEGIN IMMEDIATE"
		}
		if _, err := c.ExecContext(ctx, begin); err != nil {
			return err
		}
		if err := fn(c); err != nil {
			_, _ = c.ExecContext(ctx, "ROLLBACK")
			return err
		}
		_, err = c.ExecContext(ctx, "COMMIT")
		return err
	}
	ledger := payouts.New(run, env.Now)
	fake := &ordersFake{}
	svc := &seatcheckout.Service{Run: run, Now: env.Now, Root: root, Client: fake,
		Record:    func(in payouts.OrderInput) (bool, error) { return ledger.Record(in) },
		SetRefund: ledger.SetRefund}
	rt := &hubroutes.Runtime{
		Fallback: http.NotFoundHandler(), Enabled: true, Service: env.Service, Offers: true,
		Orders: &seatcheckout.Channel{CheckoutURL: "https://openwises.com/seat-checkout", Available: svc.Available,
			After: func() { _, _ = svc.ProcessActions(context.Background()) }},
		Peer:        func(r *http.Request) (string, error) { return "203.0.113.7", nil },
		OwnerHandle: func(r *http.Request) string { return "" },
	}
	return &ordersWorld{env: env, db: db, rt: rt, svc: svc, fake: fake, root: root}
}

// post sends body on path with a fresh DPoP proof bound to the
// instance access token; auth=false omits the Authorization header.
func (w *ordersWorld) post(t *testing.T, path string, body any, auth bool) (int, map[string]any) {
	t.Helper()
	raw, _ := json.Marshal(body)
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	access := w.env.Grant.AccessToken
	req.Header.Set("DPoP", w.env.Proof(t, path, &access))
	if auth {
		req.Header.Set("Authorization", "DPoP "+access)
	}
	rec := httptest.NewRecorder()
	w.rt.ServeHTTP(rec, req)
	var out map[string]any
	dec := json.NewDecoder(bytes.NewReader(rec.Body.Bytes()))
	dec.UseNumber()
	_ = dec.Decode(&out)
	return rec.Code, out
}

// seedSeat stores a seat (order + subscription) of instance with one
// delivery of kind.
func (w *ordersWorld) seedSeat(t *testing.T, seat, instance, buyer string) {
	t.Helper()
	for _, q := range []string{
		`INSERT INTO seat_orders(order_ref,instance_id,offer_id,plan_id,plan_name,seats,period,owner_uid,buyer_ref,
price_minor,currency,mode,status,created,updated) VALUES(?,?,2,2,'1 Seat',1,'month','owner',?,2250,'USD','subscription','paid',1,1)`,
		`INSERT INTO seat_subscriptions(seat_ref,subscription_id,instance_id,owner_uid,buyer_ref,offer_id,status,created,updated)
VALUES(?,'sub_'||substr(?,5,12),?,'owner',?,2,'active',1,1)`,
	} {
		args := []any{seat, instance, buyer}
		if strings.Contains(q, "seat_subscriptions") {
			args = []any{seat, seat, instance, buyer}
		}
		if _, err := w.db.Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
}

func (w *ordersWorld) seedDelivery(t *testing.T, ref, seat, instance, kind string, seq int64) {
	t.Helper()
	if _, err := w.db.Exec(`INSERT INTO seat_deliveries(delivery_ref,seat_ref,instance_id,kind,period_end,created,seq) VALUES(?,?,?,?,?,?,?)`,
		ref, seat, instance, kind, int64(1700000000), seq, seq); err != nil {
		t.Fatal(err)
	}
}

func refOf(n int) string { return fmt.Sprintf("sco_%032x", n) }

func orderRefs(t *testing.T, out map[string]any) []string {
	t.Helper()
	list, ok := out["orders"].([]any)
	if !ok {
		t.Fatalf("orders missing: %v", out)
	}
	var refs []string
	for _, o := range list {
		refs = append(refs, o.(map[string]any)["order_ref"].(string))
	}
	return refs
}

func ordersPoll(instance string, acks ...map[string]any) map[string]any {
	list := []any{}
	for _, a := range acks {
		list = append(list, a)
	}
	return map[string]any{"schema_version": 1, "instance_id": instance, "acks": list, "cancels": []any{}}
}

func ack(ref, state string) map[string]any { return map[string]any{"order_ref": ref, "state": state} }

func cancelReq(seat, buyer string) map[string]any {
	return map[string]any{"seat_ref": seat, "buyer_ref": buyer}
}

func TestOrdersHTTPDeliveryAndAck(t *testing.T) {
	w := newOrdersWorld(t)
	w.seedSeat(t, refOf(100), "instance-A", "17")
	w.seedSeat(t, refOf(200), "instance-B", "18")
	w.seedDelivery(t, refOf(2), refOf(100), "instance-A", "grant", 2)
	w.seedDelivery(t, refOf(1), refOf(100), "instance-A", "revoke", 3) // after the grant despite its ref
	w.seedDelivery(t, refOf(3), refOf(200), "instance-B", "grant", 1)
	code, out := w.post(t, seatcheckout.OrdersPath, ordersPoll("instance-A"), true)
	if code != 200 {
		t.Fatalf("poll: %d %v", code, out)
	}
	if refs := orderRefs(t, out); len(refs) != 2 || refs[0] != refOf(2) || refs[1] != refOf(1) {
		t.Fatalf("delivered %v (causal order)", refs)
	}
	first := out["orders"].([]any)[0].(map[string]any)
	if len(first) != 12 || first["kind"] != "grant" || first["seat_ref"] != refOf(100) || first["buyer_ref"] != "17" ||
		first["currency"] != "USD" || first["price_minor"] != json.Number("2250") || first["period_end"] != json.Number("1700000000") {
		t.Fatalf("order wire %v", first)
	}
	if c := out["checkout"].(map[string]any); c["available"] != false || c["url"] != "" {
		t.Fatalf("checkout %v", c)
	}
	// Redelivered until acknowledged.
	_, out = w.post(t, seatcheckout.OrdersPath, ordersPoll("instance-A"), true)
	if len(orderRefs(t, out)) != 2 {
		t.Fatal("redelivery missing")
	}
	// Ack one (another instance's ack is ignored).
	_, out = w.post(t, seatcheckout.OrdersPath, ordersPoll("instance-A", ack(refOf(2), "applied"), ack(refOf(3), "applied")), true)
	if acked := out["acked"].([]any); len(acked) != 1 || acked[0] != refOf(2) {
		t.Fatalf("acked %v", out["acked"])
	}
	if refs := orderRefs(t, out); len(refs) != 1 || refs[0] != refOf(1) {
		t.Fatalf("after ack %v", refs)
	}
	var b int64
	_ = w.db.QueryRow(`SELECT acked_at FROM seat_deliveries WHERE delivery_ref=?`, refOf(3)).Scan(&b)
	if b != 0 {
		t.Fatal("foreign delivery acknowledged")
	}
	_, out = w.post(t, seatcheckout.OrdersPath, ordersPoll("instance-A", ack(refOf(2), "duplicate"), ack(refOf(1), "revoked")), true)
	if acked := out["acked"].([]any); len(acked) != 2 || len(orderRefs(t, out)) != 0 {
		t.Fatalf("re-ack %v", out)
	}
	var state string
	_ = w.db.QueryRow(`SELECT ack_state FROM seat_deliveries WHERE delivery_ref=?`, refOf(2)).Scan(&state)
	if state != "applied" {
		t.Fatalf("ack state overwritten: %s", state)
	}
	if err := os.WriteFile(filepath.Join(w.root, seatcheckout.KeyFile), []byte("rk_test_0123456789abcdef"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, out = w.post(t, seatcheckout.OrdersPath, ordersPoll("instance-A"), true)
	if c := out["checkout"].(map[string]any); c["available"] != true || c["url"] != "https://openwises.com/seat-checkout" {
		t.Fatalf("checkout %v", c)
	}
}

func TestOrdersHTTPBuyerCancel(t *testing.T) {
	w := newOrdersWorld(t)
	if err := os.WriteFile(filepath.Join(w.root, seatcheckout.KeyFile), []byte("rk_test_0123456789abcdef"), 0o600); err != nil {
		t.Fatal(err)
	}
	w.seedSeat(t, refOf(100), "instance-A", "17")
	w.seedSeat(t, refOf(200), "instance-B", "18")
	body := ordersPoll("instance-A")
	body["cancels"] = []any{cancelReq(refOf(100), "17"), cancelReq(refOf(200), "18"), cancelReq(refOf(300), "17")}
	code, out := w.post(t, seatcheckout.OrdersPath, body, true)
	if code != 200 {
		t.Fatalf("%d %v", code, out)
	}
	if c := out["cancels"].([]any); len(c) != 1 || c[0] != refOf(100) {
		t.Fatalf("accepted %v (foreign / unknown seats must be ignored)", c)
	}
	if len(w.fake.periodEnd) != 1 || w.fake.periodEnd[0] != "sub_"+refOf(100)[4:16] {
		t.Fatalf("stripe %v", w.fake.periodEnd)
	}
	seat, _ := w.svc.LoadSeat(refOf(100))
	if seat.CancelAtPeriodEnd != 1 || seat.CancelReason != "buyer" || seat.PendingAction != "" {
		t.Fatalf("seat %+v", seat)
	}
	if other, _ := w.svc.LoadSeat(refOf(200)); other.CancelAtPeriodEnd != 0 || other.PendingAction != "" {
		t.Fatal("another instance's seat cancelled")
	}
	// Wrong buyer for the seat: ignored. Repeat: accepted, no new call.
	body = ordersPoll("instance-A")
	body["cancels"] = []any{cancelReq(refOf(100), "99")}
	_, out = w.post(t, seatcheckout.OrdersPath, body, true)
	if len(out["cancels"].([]any)) != 0 {
		t.Fatal("wrong buyer accepted")
	}
	body["cancels"] = []any{cancelReq(refOf(100), "17")}
	_, out = w.post(t, seatcheckout.OrdersPath, body, true)
	if len(out["cancels"].([]any)) != 1 || len(w.fake.periodEnd) != 1 {
		t.Fatalf("repeat %v %v", out["cancels"], w.fake.periodEnd)
	}
}

func TestOrdersHTTPAuthAndShape(t *testing.T) {
	w := newOrdersWorld(t)
	w.seedSeat(t, refOf(100), "instance-A", "17")
	w.seedDelivery(t, refOf(1), refOf(100), "instance-A", "grant", 1)
	if code, out := w.post(t, seatcheckout.OrdersPath, ordersPoll("instance-A"), false); code != 401 || out["error"] != "invalid_token" {
		t.Fatalf("no token: %d %v", code, out)
	}
	if code, out := w.post(t, seatcheckout.OrdersPath, ordersPoll("instance-B"), true); code != 403 || out["error"] != "binding_mismatch" {
		t.Fatalf("foreign instance: %d %v", code, out)
	}
	// Three keys (no cancels) is still accepted.
	if code, _ := w.post(t, seatcheckout.OrdersPath, map[string]any{"schema_version": 1, "instance_id": "instance-A", "acks": []any{}}, true); code != 200 {
		t.Fatalf("3-key poll: %d", code)
	}
	for name, body := range map[string]map[string]any{
		"extra key":    {"schema_version": 1, "instance_id": "instance-A", "acks": []any{}, "x": 1},
		"bad version":  {"schema_version": 2, "instance_id": "instance-A", "acks": []any{}},
		"bad ref":      ordersPoll("instance-A", ack("sco_123", "applied")),
		"bad state":    ordersPoll("instance-A", ack(refOf(1), "granted")),
		"dup ack":      ordersPoll("instance-A", ack(refOf(1), "applied"), ack(refOf(1), "applied")),
		"bad cancel":   {"schema_version": 1, "instance_id": "instance-A", "acks": []any{}, "cancels": []any{cancelReq("x", "17")}},
		"cancel buyer": {"schema_version": 1, "instance_id": "instance-A", "acks": []any{}, "cancels": []any{cancelReq(refOf(100), "a b")}},
	} {
		if code, out := w.post(t, seatcheckout.OrdersPath, body, true); code != 400 || out["error"] != "invalid_request" {
			t.Errorf("%s: %d %v", name, code, out)
		}
	}
	w.rt.Orders = nil
	if code, _ := w.post(t, seatcheckout.OrdersPath, ordersPoll("instance-A"), true); code != 404 {
		t.Fatalf("disabled: %d", code)
	}
}

// End to end with a fake Stripe client: offers report -> checkout ->
// session + first invoice -> grant delivered and acked -> renewal ->
// second grant -> buyer cancel (Stripe cancel_at_period_end) ->
// subscription.updated -> cancel_renewal -> refund -> revoke + Stripe
// cancel.
func TestSeatOrderEndToEnd(t *testing.T) {
	w := newOrdersWorld(t)
	ctx := context.Background()
	offer := map[string]any{"id": 2, "plan_id": 2, "name": "1 Seat", "name_zh": "1席位", "name_en": "1 Seat",
		"ai_category": "Claude", "seats": 1, "price_minor": 2250, "currency": "USD", "period": "month", "enabled": true}
	if code, out := w.post(t, instanceoffers.Path, map[string]any{"schema_version": 1, "instance_id": "instance-A", "offers": []any{offer}}, true); code != 200 {
		t.Fatalf("offers: %d %v", code, out)
	}
	req := seatcheckout.Request{InstanceID: "instance-A", OfferID: 2, BuyerRef: "17"}
	if _, err := w.svc.Start(ctx, req, 2250, "USD", "en"); err != seatcheckout.ErrNotAvailable {
		t.Fatalf("no key: %v", err)
	}
	if err := os.WriteFile(filepath.Join(w.root, seatcheckout.KeyFile), []byte("rk_test_0123456789abcdef\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := w.svc.Start(ctx, req, 2000, "USD", "en"); err != seatcheckout.ErrPriceChanged {
		t.Fatalf("tampered: %v", err)
	}
	if _, err := w.svc.Start(ctx, req, 2250, "USD", "en"); err != nil {
		t.Fatal(err)
	}
	sp := w.fake.calls[0]
	if sp.Mode != "subscription" || sp.Interval != "month" || sp.UnitAmount != 2668 || len(sp.Lines) != 3 || sp.Lines[0].Amount != 2250 || sp.Lines[1].Amount != 270 || sp.Lines[2].Amount != 148 {
		t.Fatalf("session params %+v", sp)
	}
	seat := sp.OrderRef
	meta := map[string]string{}
	for _, kv := range sp.Metadata {
		meta[kv[0]] = kv[1]
	}
	now := w.env.Now()
	apply := func(id, typ string, obj map[string]any, want string) {
		t.Helper()
		raw, _ := json.Marshal(map[string]any{"id": id, "type": typ, "data": map[string]any{"object": obj}})
		handled, result, err := w.svc.ApplyEvent(raw)
		if !handled || err != nil || !strings.Contains(result, want) {
			t.Fatalf("%s: %v %q %v", id, handled, result, err)
		}
	}
	invoice := func(id, pi, reason string, end int64) map[string]any {
		return map[string]any{"id": id, "billing_reason": reason, "amount_paid": 2668, "currency": "usd", "payment_intent": pi,
			"parent": map[string]any{"subscription_details": map[string]any{"subscription": "sub_e2e", "metadata": meta}},
			"lines":  map[string]any{"data": []any{map[string]any{"period": map[string]any{"end": end}}}}}
	}
	apply("evt_cs", "checkout.session.completed", map[string]any{"id": "cs_e2e_1", "mode": "subscription", "client_reference_id": seat,
		"payment_status": "paid", "subscription": "sub_e2e", "metadata": meta}, "seat-subscribed")
	apply("evt_i1", "invoice.paid", invoice("in_e1", "pi_e1", "subscription_create", now+30*86400), "seat-paid")
	var tier string
	var fee, net int64
	if err := w.db.QueryRow(`SELECT tier,fee_minor,net_minor FROM platform_orders WHERE order_id='in_e1'`).Scan(&tier, &fee, &net); err != nil || tier != "" || fee != 270 || net != 2250 {
		t.Fatalf("ledger %s %d %d %v", tier, fee, net, err)
	}
	poll := func(body map[string]any) map[string]any {
		t.Helper()
		code, out := w.post(t, seatcheckout.OrdersPath, body, true)
		if code != 200 {
			t.Fatalf("poll %d %v", code, out)
		}
		return out
	}
	out := poll(ordersPoll("instance-A"))
	g1 := out["orders"].([]any)
	if len(g1) != 1 || g1[0].(map[string]any)["kind"] != "grant" || g1[0].(map[string]any)["period_end"] != json.Number(fmt.Sprint(now+30*86400)) {
		t.Fatalf("first grant %v", out)
	}
	r1 := g1[0].(map[string]any)["order_ref"].(string)
	poll(ordersPoll("instance-A", ack(r1, "applied")))
	apply("evt_i2", "invoice.paid", invoice("in_e2", "pi_e2", "subscription_cycle", now+60*86400), "seat-renewed")
	out = poll(ordersPoll("instance-A"))
	if refs := orderRefs(t, out); len(refs) != 1 || refs[0] == r1 {
		t.Fatalf("renewal delivery %v", refs)
	}
	r2 := orderRefs(t, out)[0]
	// Buyer cancels through the instance; acked in the same poll.
	body := ordersPoll("instance-A", ack(r2, "applied"))
	body["cancels"] = []any{cancelReq(seat, "17")}
	out = poll(body)
	if len(out["cancels"].([]any)) != 1 || len(w.fake.periodEnd) != 1 || w.fake.periodEnd[0] != "sub_e2e" {
		t.Fatalf("cancel %v %v", out, w.fake.periodEnd)
	}
	apply("evt_su", "customer.subscription.updated", map[string]any{"id": "sub_e2e", "status": "active", "cancel_at_period_end": true,
		"metadata": meta, "current_period_end": now + 60*86400}, "seat-renewal-stopped")
	out = poll(ordersPoll("instance-A"))
	cr := out["orders"].([]any)
	if len(cr) != 1 || cr[0].(map[string]any)["kind"] != "cancel_renewal" {
		t.Fatalf("cancel_renewal %v", out)
	}
	poll(ordersPoll("instance-A", ack(cr[0].(map[string]any)["order_ref"].(string), "applied")))
	// Full refund of the renewal: revoke delivered, subscription cancelled.
	apply("evt_rf", "charge.refunded", map[string]any{"id": "ch_e2", "payment_intent": "pi_e2", "refunded": true}, "seat-refunded:cancelled:revoked")
	if len(w.fake.cancelled) != 1 || w.fake.cancelled[0] != "sub_e2e" {
		t.Fatalf("stripe cancel %v", w.fake.cancelled)
	}
	out = poll(ordersPoll("instance-A"))
	rv := out["orders"].([]any)
	if len(rv) != 1 || rv[0].(map[string]any)["kind"] != "revoke" || rv[0].(map[string]any)["seat_ref"] != seat {
		t.Fatalf("revoke %v", out)
	}
	// A non-seat session is not handled here.
	raw, _ := json.Marshal(map[string]any{"id": "evt_fee", "type": "checkout.session.completed", "data": map[string]any{"object": map[string]any{"id": "cs_x"}}})
	if handled, _, _ := w.svc.ApplyEvent(raw); handled {
		t.Fatal("fee-tier session routed to seats")
	}
}
