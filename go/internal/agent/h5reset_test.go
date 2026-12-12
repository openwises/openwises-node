package agent

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"openwises/platform/internal/nodeconnectivity"
)

// fakeResetSender answers 400 to a usage report carrying h5_reset when
// refuse is set (a centre before the 80% notice release).
type fakeResetSender struct {
	fakeCapsSender
	refuseReset bool
	resets      []map[string]map[string]int64
}

func (f *fakeResetSender) ExchangeNodeConfigCaps(ctx context.Context, applied int64, usage []connectivity.SeatUsage, ws *connectivity.SeatWorkspaces,
	ide []string, rel *connectivity.NodeRelease, caps []string) (*connectivity.NodeConfigReply, error) {
	got := map[string]map[string]int64{}
	for _, u := range usage {
		if u.HasReset() {
			got[u.SeatRef] = u.Reset
		}
	}
	f.resets = append(f.resets, got)
	if f.refuseReset && len(got) > 0 {
		f.caps = append(f.caps, caps)
		return nil, &connectivity.StatusError{Status: 400, Code: "invalid_request"}
	}
	return f.fakeCapsSender.ExchangeNodeConfigCaps(ctx, applied, usage, ws, ide, rel, caps)
}

func resetSetup(t *testing.T) (*OrdersSync, *fakeResetSender, string, int64) {
	t.Helper()
	s, fc, _, now := capsSetup(t, true)
	f := &fakeResetSender{fakeCapsSender: *fc}
	s.Sender = f
	ref := "sco_" + strings.Repeat("a1", 16)
	n := int64(*now)
	// claude: resets in an hour (sent); codex: 7 hours away (left out).
	body := fmt.Sprintf(`{"schema_version":1,"seats":[{"seat_ref":%q,"usage":{"claude":{"h5":84,"week":30,"h5_reset":%d},"codex":{"h5":10,"week":5,"h5_reset":%d}}}]}`,
		ref, n+3600, n+7*3600)
	if err := os.WriteFile(filepath.Join(s.Dir, nodeUsageName), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return s, f, ref, n
}

func TestSeatUsageH5ResetSent(t *testing.T) {
	s, f, ref, n := resetSetup(t)
	if err := s.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(f.resets) != 1 || len(f.resets[0][ref]) != 1 || f.resets[0][ref]["claude"] != n+3600 {
		t.Fatalf("resets %v", f.resets)
	}
	if u := f.usage[0]; len(u) != 1 || u[0].Usage["claude"] != [2]int64{84, 30} || u[0].Usage["codex"] != [2]int64{10, 5} {
		t.Fatalf("usage %v", u)
	}
}

// An older centre refuses the key: the report goes again without it
// (caps kept), and the reset times stay off until the hold ends.
func TestSeatUsageH5ResetFallback(t *testing.T) {
	s, f, ref, n := resetSetup(t)
	f.refuseReset = true
	if err := s.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(f.resets) != 2 || len(f.resets[1]) != 0 || len(f.usage) != 1 || f.usage[0][0].Usage["claude"] != [2]int64{84, 30} {
		t.Fatalf("fallback resets %v usage %v", f.resets, f.usage)
	}
	if len(f.caps) != 2 || strings.Join(f.caps[1], ",") != "update_check" {
		t.Fatalf("caps dropped with the reset: %v", f.caps)
	}
	_ = s.Sync(context.Background())
	if len(f.resets) != 3 || len(f.resets[2]) != 0 {
		t.Fatalf("reset sent during hold: %v", f.resets)
	}
	// After the hold the key is tried again.
	later := n + nodeConfigMaxBackoff + 1
	s.Clock = func() float64 { return float64(later) }
	body := fmt.Sprintf(`{"schema_version":1,"seats":[{"seat_ref":%q,"usage":{"claude":{"h5":90,"week":31,"h5_reset":%d}}}]}`, ref, later+1800)
	path := filepath.Join(s.Dir, nodeUsageName)
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	at := time.Unix(later, 0)
	_ = os.Chtimes(path, at, at)
	f.refuseReset = false
	_ = s.Sync(context.Background())
	if last := f.resets[len(f.resets)-1]; len(last[ref]) != 1 {
		t.Fatalf("reset not retried after hold: %v", f.resets)
	}
}
