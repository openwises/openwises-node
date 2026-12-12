package instanceweb

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"testing"

	"openwises/platform/internal/gateway"
)

// Golden replay for the moderation / review / request-log admin area
// (testdata/golden_mdp.json from go/fixtures/generate_instanceweb_mdp_golden.py).
// The gateway.request_logs fake returns the scenario's recorded CSV-shaped
// records normalized by gateway.NormalizeLogRecord (Python built them with
// gateway._normalize_log_row) or the GatewayError; every call is recorded
// and compared, followed by the decrypted kv_store after the request.

type mdpRecorder struct {
	mu    sync.Mutex
	calls []any
}

func (r *mdpRecorder) add(v any) {
	r.mu.Lock()
	r.calls = append(r.calls, v)
	r.mu.Unlock()
}

type mdpFakeGateway struct {
	want map[string]any // the scenario's recorded gateway.request_logs call (nil: none)
	rec  *mdpRecorder
}

var errMdpFakeDown = errors.New("Gateway usage could not be verified.")

func (f mdpFakeGateway) RequestLogs(_ context.Context, days int64) ([]gateway.LogRow, error) {
	call := map[string]any{"call": "gateway.request_logs", "kwargs": map[string]any{"days": days, "account": nil}}
	if f.want == nil || f.want["result"] != "rows" {
		call["result"] = "error"
		f.rec.add(call)
		return nil, errMdpFakeDown
	}
	records, _ := f.want["records"].([]any)
	call["result"], call["records"] = "rows", records
	f.rec.add(call)
	out := []gateway.LogRow{}
	for _, x := range records {
		m, _ := x.(map[string]any)
		row, err := gateway.NormalizeLogRecord(func(k string) any {
			if v, ok := m[k]; ok {
				return v
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
		out = append(out, row)
	}
	return out, nil
}

func (a *App) mdpTestChecks(t *testing.T) []any {
	c := context.Background()
	rows, err := a.Store.Rows(c, "SELECT key FROM kv_store ORDER BY key")
	if err != nil {
		t.Fatal(err)
	}
	kv := map[string]any{}
	for _, r := range rows {
		k := pyStr(r["key"])
		if v, ok, _ := a.Store.KVGet(c, k); ok {
			kv[k] = v
		} else {
			kv[k] = nil
		}
	}
	return []any{map[string]any{"check": "kv", "kv": kv}}
}

func TestMdpGolden(t *testing.T) {
	g := loadGoldenFile(t, "golden_mdp.json")
	recs := map[string]*mdpRecorder{}
	var recsMu sync.Mutex
	goldenAfter[g] = func(t *testing.T, a *App, sc *goldenScenario) {
		recsMu.Lock()
		rec := recs[sc.Name]
		recsMu.Unlock()
		got := append(append([]any{}, rec.calls...), a.mdpTestChecks(t)...)
		gj, _ := json.Marshal(got)
		wj, _ := json.Marshal(sc.SideCalls)
		if !jsonEquivalent(gj, wj) {
			t.Errorf("side calls\n got %s\nwant %s", gj, wj)
		}
	}
	t.Cleanup(func() { delete(goldenAfter, g) })
	replayGolden(t, g, func(t *testing.T, a *App, sc *goldenScenario) {
		rec := &mdpRecorder{}
		recsMu.Lock()
		recs[sc.Name] = rec
		recsMu.Unlock()
		var want map[string]any
		for _, c := range sc.SideCalls {
			if c["call"] == "gateway.request_logs" {
				want = c
			}
		}
		mdpSetGateway(a, mdpFakeGateway{want: want, rec: rec})
		MdpSetEnvMode(a, func() string { return "shadow" })
	})
}

// The unwired seam behaves like an unreachable gateway: the page renders
// the "unavailable" notice, never rows.
func TestMdpUnwiredGatewayShowsNotice(t *testing.T) {
	g := loadGoldenFile(t, "golden_mdp.json")
	var sc *goldenScenario
	for i := range g.Scenarios {
		if g.Scenarios[i].Name == "mdp_req_down_zh" {
			sc = &g.Scenarios[i]
		}
	}
	if sc == nil {
		t.Fatal("scenario mdp_req_down_zh missing")
	}
	a, _ := goldenApp(t, g, sc.World)
	if _, err := mdpOf(a).gw.RequestLogs(context.Background(), 7); err == nil {
		t.Fatal("unwired request_logs succeeded")
	}
	MdpSetGateway(a, nil)
	if _, ok := mdpOf(a).gw.(mdpUnwiredGateway); !ok {
		t.Fatal("MdpSetGateway(nil) did not restore the unwired seam")
	}
}
