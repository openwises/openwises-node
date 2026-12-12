package agent

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"openwises/platform/internal/nodeconnectivity"
)

type fakeExtraSender struct {
	fakeCapsSender
	extra   []connectivity.NodeConfigExtra
	accepts []string
	relays  []connectivity.Relay
}

func (f *fakeExtraSender) ExchangeNodeConfigExtra(ctx context.Context, applied int64, usage []connectivity.SeatUsage, ws *connectivity.SeatWorkspaces,
	ide []string, rel *connectivity.NodeRelease, caps []string, extra connectivity.NodeConfigExtra) (*connectivity.NodeConfigReply, error) {
	f.extra = append(f.extra, extra)
	r, err := f.ExchangeNodeConfigCaps(ctx, applied, usage, ws, ide, rel, caps)
	if r != nil {
		r.Accepts = f.accepts
		if f.relays != nil {
			r.Relays, r.RelaysSent = f.relays, true
		}
	}
	return r, err
}

// 1.0.15: the caps add seat_policy, upstream_state and seat_diag; the
// fresh upstream.json and the usage rows' seat_error / ide_diag go along.
func TestNodeConfigExtra115(t *testing.T) {
	s, base, _, now := capsSetup(t, false)
	f := &fakeExtraSender{fakeCapsSender: *base}
	s.Sender = f
	gen := strconv.FormatInt(int64(*now), 10)
	up := `{"schema_version":1,"generated_at":` + gen + `,"upstream":[{"ref":"0123456789ab","family":"claude","tier":"ultra","status":"ok","until":0,"h5_used":40,"week_used":36,"week_reset":1795000000,"changed_at":1}]}`
	if err := os.WriteFile(filepath.Join(s.Dir, "upstream.json"), []byte(up), 0o600); err != nil {
		t.Fatal(err)
	}
	usage := `{"schema_version":1,"seats":[{"seat_ref":"sco_0123456789abcdef0123456789abcdef","usage":{"claude":{"h5":10,"week":5}},"seat_error":{"class":"allowance","status":429,"at":1},"ide_diag":null}]}`
	if err := os.WriteFile(filepath.Join(s.Dir, "usage.json"), []byte(usage), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(f.caps) != 1 || strings.Join(f.caps[0], ",") != "seat_policy,upstream_state,upstream_spend,seat_diag,relay_legs,latency_probe,seat_activity,revoke_refunded" {
		t.Fatalf("caps %v", f.caps)
	}
	// no acknowledgement yet: today's shape only
	if len(f.extra) != 1 || f.extra[0].Upstream != nil || f.extra[0].SeatDiag != nil {
		t.Fatalf("sent before the centre accepted: %+v", f.extra)
	}
	f.accepts = []string{"upstream_state", "seat_diag"}
	if err := s.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := s.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	last := len(f.extra) - 1
	if len(f.extra[last].Upstream) != 1 || f.extra[last].Upstream[0].Tier != "ultra" {
		t.Fatalf("upstream %+v", f.extra)
	}
	d, ok := f.extra[last].SeatDiag["sco_0123456789abcdef0123456789abcdef"]
	if !ok || !strings.Contains(string(d.SeatError), "allowance") || d.IDEDiag != nil {
		t.Fatalf("seat diag %+v", f.extra[last].SeatDiag)
	}
	// a stale upstream report is not sent
	old := strconv.FormatInt(int64(*now)-3600, 10)
	_ = os.WriteFile(filepath.Join(s.Dir, "upstream.json"), []byte(strings.Replace(up, gen, old, 1)), 0o600)
	if got := s.upstreamState(); got != nil {
		t.Fatalf("stale upstream sent: %+v", got)
	}
}

// relay_legs: the assigned relays go to relays.json for the instance web.
func TestRelaysFile(t *testing.T) {
	s, base, _, _ := capsSetup(t, false)
	f := &fakeExtraSender{fakeCapsSender: *base}
	f.relays = []connectivity.Relay{{ID: "de1", URL: "wss://de1.example/leg", Ticket: "t.s"}}
	s.Sender = f
	if err := s.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(s.Dir, "relays.json"))
	if err != nil || !strings.Contains(string(raw), `"node":"inst-1"`) || !strings.Contains(string(raw), `"url":"wss://de1.example/leg"`) {
		t.Fatalf("relays.json: %s %v", raw, err)
	}
	if st, _ := os.Stat(filepath.Join(s.Dir, "relays.json")); st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", st.Mode())
	}
	f.relays = []connectivity.Relay{}
	_ = s.Sync(context.Background())
	raw, _ = os.ReadFile(filepath.Join(s.Dir, "relays.json"))
	if !strings.Contains(string(raw), `"relays":[]`) {
		t.Fatalf("legs not turned off: %s", raw)
	}
}
