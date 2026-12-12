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

// seat_activity (1.0.24): last_active / conv_24h ride on the usage rows
// only when the cap is sent; out-of-range values are refused locally.
func TestExchangeNodeConfigSeatActivity(t *testing.T) {
	creds := newTestCreds(t)
	setReadyExpiring(t, creds)
	iid := creds.Binding.InstanceID
	var got map[string]any
	tr := newTestTransport(t, creds, roundTripFunc(func(r *http.Request) (*http.Response, error) {
		raw, _ := io.ReadAll(r.Body)
		got = nil
		_ = json.Unmarshal(raw, &got)
		return jsonResp(200, `{"rev":3,"config":`+testNodeDoc(iid)+`}`), nil
	}))
	ref := "sco_" + strings.Repeat("1", 32)
	usage := []SeatUsage{{SeatRef: ref, Usage: map[string][2]int64{"claude": {40, 12}}}}
	extra := NodeConfigExtra{SeatActivity: map[string]SeatActivity{ref: {LastActive: 1795000000, Conv24h: 3}}}
	row := func() map[string]any { return got["usage"].([]any)[0].(map[string]any) }
	// cap not sent: nothing extra
	if _, err := tr.ExchangeNodeConfigExtra(context.Background(), 2, usage, nil, nil, nil, []string{CapSeatPolicy}, extra); err != nil {
		t.Fatal(err)
	}
	if _, ok := row()["last_active"]; ok {
		t.Fatalf("sent without the cap: %v", row())
	}
	caps := []string{CapSeatPolicy, CapSeatActivity}
	if _, err := tr.ExchangeNodeConfigExtra(context.Background(), 2, usage, nil, nil, nil, caps, extra); err != nil {
		t.Fatal(err)
	}
	if row()["last_active"] != float64(1795000000) || row()["conv_24h"] != float64(3) {
		t.Fatalf("row %v", row())
	}
	for _, bad := range []SeatActivity{{-1, 0}, {1<<40 + 1, 0}, {0, -1}, {0, 10001}} {
		x := NodeConfigExtra{SeatActivity: map[string]SeatActivity{ref: bad}}
		if _, err := tr.ExchangeNodeConfigExtra(context.Background(), 2, usage, nil, nil, nil, caps, x); !errors.Is(err, ErrCredentials) {
			t.Fatalf("%+v accepted: %v", bad, err)
		}
	}
	if !(SeatActivity{1 << 40, 10000}).Valid() || !(SeatActivity{}).Valid() {
		t.Fatal("bounds")
	}
}
