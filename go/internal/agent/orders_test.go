package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"openwises/platform/internal/nodeconnectivity"
)

type fakeOrdersSender struct {
	calls   [][]connectivity.OrderAck
	cancels [][]connectivity.OrderCancel
	reply   func(acks []connectivity.OrderAck) *connectivity.OrdersReply
	err     error
}

func (f *fakeOrdersSender) ExchangeOrders(_ context.Context, acks []connectivity.OrderAck, cancels []connectivity.OrderCancel) (*connectivity.OrdersReply, error) {
	f.calls = append(f.calls, acks)
	f.cancels = append(f.cancels, cancels)
	if f.err != nil {
		return nil, f.err
	}
	return f.reply(acks), nil
}

const ref1 = "sco_11111111111111111111111111111111"

const seat1 = "sco_99999999999999999999999999999999"

// instanceOrder mirrors instanceweb.PlatformOrder (the web decodes the
// hand-off file with unknown fields refused).
type instanceOrder struct {
	OrderRef   string `json:"order_ref"`
	Kind       string `json:"kind"`
	SeatRef    string `json:"seat_ref"`
	PeriodEnd  int64  `json:"period_end"`
	OfferID    int64  `json:"offer_id"`
	PlanID     int64  `json:"plan_id"`
	Seats      int64  `json:"seats"`
	Period     string `json:"period"`
	BuyerRef   string `json:"buyer_ref"`
	PriceMinor int64  `json:"price_minor"`
	Currency   string `json:"currency"`
	PaidAt     int64  `json:"paid_at"`
}

func TestOrdersSyncDeliveryAndAck(t *testing.T) {
	dir := t.TempDir()
	order := connectivity.SeatOrder{OrderRef: ref1, Kind: "grant", SeatRef: seat1, PeriodEnd: 99, OfferID: 2, PlanID: 2, Seats: 1, Period: "month", BuyerRef: "17", PriceMinor: 2250, Currency: "USD", PaidAt: 5}
	centreAcked := false
	f := &fakeOrdersSender{reply: func(acks []connectivity.OrderAck) *connectivity.OrdersReply {
		r := &connectivity.OrdersReply{InstanceID: "inst-1", Available: true, URL: "https://openwises.com/seat-checkout"}
		for _, a := range acks {
			r.Acked = append(r.Acked, a.Ref)
			centreAcked = true
		}
		if !centreAcked {
			r.Orders = []connectivity.SeatOrder{order}
		}
		return r
	}}
	s := &OrdersSync{Dir: dir, Sender: f, Clock: func() float64 { return 1000 }}
	ctx := context.Background()
	if err := s.Sync(ctx); err != nil || s.CurrentState() != "synced" {
		t.Fatalf("sync: %v %s", err, s.CurrentState())
	}
	raw, err := os.ReadFile(filepath.Join(dir, ref1+".order.json"))
	if err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var got instanceOrder
	if err := dec.Decode(&got); err != nil || got.OrderRef != ref1 || got.Kind != "grant" || got.SeatRef != seat1 || got.PeriodEnd != 99 || got.BuyerRef != "17" || got.PriceMinor != 2250 {
		t.Fatalf("order file %s %v", raw, err)
	}
	st, _ := os.Stat(filepath.Join(dir, ref1+".order.json"))
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %o", st.Mode().Perm())
	}
	var co map[string]any
	raw, _ = os.ReadFile(filepath.Join(dir, "checkout.json"))
	if json.Unmarshal(raw, &co) != nil || co["available"] != true || co["url"] != "https://openwises.com/seat-checkout" || co["instance_id"] != "inst-1" || len(co) != 4 {
		t.Fatalf("checkout.json %s", raw)
	}
	// Not applied yet: no ack, order redelivered (file unchanged).
	if err := s.Sync(ctx); err != nil || len(f.calls[1]) != 0 {
		t.Fatalf("second: %v %v", err, f.calls)
	}
	// The web applied it: acknowledged, then both files removed.
	if err := os.WriteFile(filepath.Join(dir, ref1+".applied.json"), []byte(`{"schema_version":1,"order_ref":"`+ref1+`","state":"applied","applied_at":9}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if acks := f.calls[2]; len(acks) != 1 || acks[0].Ref != ref1 || acks[0].State != "applied" {
		t.Fatalf("acks %v", acks)
	}
	for _, name := range []string{ref1 + ".order.json", ref1 + ".applied.json"} {
		if _, err := os.Stat(filepath.Join(dir, name)); !os.IsNotExist(err) {
			t.Fatalf("%s kept after ack", name)
		}
	}
}

func TestOrdersSyncAckLostAndRefusals(t *testing.T) {
	dir := t.TempDir()
	// A malformed result file is never acknowledged.
	_ = os.WriteFile(filepath.Join(dir, "sco_22222222222222222222222222222222.applied.json"), []byte(`{"schema_version":1,"order_ref":"sco_22222222222222222222222222222222","state":"granted","applied_at":1}`), 0o600)
	_ = os.WriteFile(filepath.Join(dir, ref1+".applied.json"), []byte(`{"schema_version":1,"order_ref":"`+ref1+`","state":"paid_review","applied_at":1}`), 0o600)
	order := connectivity.SeatOrder{OrderRef: ref1, Kind: "grant", SeatRef: seat1, PeriodEnd: 99, OfferID: 2, PlanID: 2, Seats: 1, Period: "month", BuyerRef: "17", PriceMinor: 2250, Currency: "USD", PaidAt: 5}
	now := 1000.0
	f := &fakeOrdersSender{}
	s := &OrdersSync{Dir: dir, Sender: f, Clock: func() float64 { return now }}
	// The centre lost the ack: it still sends the order and does not
	// confirm; the applied result stays, the order is not rewritten.
	f.reply = func([]connectivity.OrderAck) *connectivity.OrdersReply {
		return &connectivity.OrdersReply{InstanceID: "inst-1", Orders: []connectivity.SeatOrder{order}}
	}
	if err := s.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if acks := f.calls[0]; len(acks) != 1 || acks[0].State != "paid_review" {
		t.Fatalf("acks %v", acks)
	}
	if _, err := os.Stat(filepath.Join(dir, ref1+".order.json")); !os.IsNotExist(err) {
		t.Fatal("applied order rewritten")
	}
	if _, err := os.Stat(filepath.Join(dir, ref1+".applied.json")); err != nil {
		t.Fatal("result removed without confirmation")
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "checkout.json"))
	if !bytes.Contains(raw, []byte(`"available":false`)) {
		t.Fatalf("checkout.json %s", raw)
	}
	// Failures back off; nothing written.
	f.err = errors.New("down")
	if err := s.Sync(context.Background()); err == nil || s.CurrentState() != "failed" {
		t.Fatal("failure not reported")
	}
	if err := s.Sync(context.Background()); err != nil || s.CurrentState() != "backoff" || len(f.calls) != 2 {
		t.Fatalf("backoff: %v %s %d", err, s.CurrentState(), len(f.calls))
	}
	now += 61
	f.err = nil
	if err := s.Sync(context.Background()); err != nil || s.CurrentState() != "synced" {
		t.Fatalf("recovered: %v %s", err, s.CurrentState())
	}
	// No directory (web not upgraded): nothing sent.
	s2 := &OrdersSync{Dir: filepath.Join(dir, "missing"), Sender: f}
	n := len(f.calls)
	if err := s2.Sync(context.Background()); err != nil || s2.CurrentState() != "no_dir" || len(f.calls) != n {
		t.Fatal("polled without a hand-off directory")
	}
}

func TestOrdersSyncBuyerCancel(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(seat1+".cancel.json", `{"schema_version":1,"seat_ref":"`+seat1+`","buyer_ref":"17","requested_at":5}`)
	other := "sco_88888888888888888888888888888888"
	write(other+".cancel.json", `{"schema_version":1,"seat_ref":"`+seat1+`","buyer_ref":"17","requested_at":5}`) // name/ref mismatch
	accept := false
	f := &fakeOrdersSender{reply: func([]connectivity.OrderAck) *connectivity.OrdersReply {
		r := &connectivity.OrdersReply{InstanceID: "inst-1"}
		if accept {
			r.Cancels = []string{seat1}
		}
		return r
	}}
	s := &OrdersSync{Dir: dir, Sender: f, Clock: func() float64 { return 1 }}
	if err := s.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if c := f.cancels[0]; len(c) != 1 || c[0].SeatRef != seat1 || c[0].BuyerRef != "17" {
		t.Fatalf("cancels sent %v", c)
	}
	if _, err := os.Stat(filepath.Join(dir, seat1+".cancel.json")); err != nil {
		t.Fatal("request removed before the centre accepted it")
	}
	accept = true
	if err := s.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, seat1+".cancel.json")); !os.IsNotExist(err) {
		t.Fatal("accepted request kept")
	}
}
