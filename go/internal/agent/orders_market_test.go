package agent

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"openwises/platform/internal/nodeconnectivity"
)

type fakeMarketSender struct {
	fakeOrdersSender
	endpoints []string
}

func (f *fakeMarketSender) ExchangeOrdersMarket(ctx context.Context, acks []connectivity.OrderAck, cancels []connectivity.OrderCancel, ep string) (*connectivity.OrdersReply, error) {
	f.endpoints = append(f.endpoints, ep)
	return f.ExchangeOrders(ctx, acks, cancels)
}

// Central marketplace phase 1: market.json from the web is forwarded
// while fresh and valid; nothing else changes.
func TestOrdersSyncMarketAnnouncement(t *testing.T) {
	dir := t.TempDir()
	f := &fakeMarketSender{fakeOrdersSender: fakeOrdersSender{reply: func([]connectivity.OrderAck) *connectivity.OrdersReply {
		return &connectivity.OrdersReply{InstanceID: "inst-1"}
	}}}
	now := float64(time.Now().Unix())
	s := &OrdersSync{Dir: dir, Sender: f, Clock: func() float64 { return now }}
	write := func(body string, age time.Duration) {
		p := filepath.Join(dir, ordersMarketName)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		ts := time.Unix(int64(now), 0).Add(-age)
		_ = os.Chtimes(p, ts, ts)
	}
	sync := func() string {
		t.Helper()
		if err := s.Sync(context.Background()); err != nil {
			t.Fatal(err)
		}
		return f.endpoints[len(f.endpoints)-1]
	}
	if ep := sync(); ep != "" {
		t.Fatalf("no file: %q", ep)
	}
	write(`{"schema_version":1,"endpoint":"https://gw.node.example"}`, time.Minute)
	if ep := sync(); ep != "https://gw.node.example" {
		t.Fatalf("fresh: %q", ep)
	}
	for name, c := range map[string]struct {
		body string
		age  time.Duration
	}{
		"stale":   {`{"schema_version":1,"endpoint":"https://gw.node.example"}`, 20 * time.Minute},
		"http":    {`{"schema_version":1,"endpoint":"http://gw.node.example"}`, 0},
		"unknown": {`{"schema_version":1,"endpoint":"https://gw.node.example","x":1}`, 0},
		"version": {`{"schema_version":2,"endpoint":"https://gw.node.example"}`, 0},
	} {
		write(c.body, c.age)
		if ep := sync(); ep != "" {
			t.Errorf("%s: %q", name, ep)
		}
	}
}
