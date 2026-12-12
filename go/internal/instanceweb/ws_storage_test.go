package instanceweb

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWorkspaceQuotaStorageAndDisk(t *testing.T) {
	a, _ := marketApp(t)
	ctx := context.Background()
	now := a.nowUnix()
	seat := seatRefN("c")
	if state, err := a.ApplyPlatformOrder(ctx, marketGrant(seatRefN("e"), seat, now+30*86400)); err != nil || state != "applied" {
		t.Fatalf("grant: %q %v", state, err)
	}
	a.PlatformOrdersDir = t.TempDir()
	rows, err := wsUsageTargets(ctx, a.Store.DB)
	if err != nil || len(rows) != 1 {
		t.Fatalf("targets %v %v", rows, err)
	}
	ref := pyStr(rows[0]["buyer_ref"])
	old := wsHygieneRun
	t.Cleanup(func() { wsHygieneRun = old })
	wsHygieneRun = func(_ *App, _ context.Context, action string, _ int64, _ string, _ json.RawMessage) (json.RawMessage, error) {
		if action != "ws-usage" {
			t.Fatalf("action %s", action)
		}
		return json.RawMessage(`{"state":"ok","used":800,"trash_bytes":50,"disk":{"total":107374182400,"free":1073741824,"nearly_full":true}}`), nil
	}
	var logs []string
	logf := func(s string) { logs = append(logs, s) }

	t.Setenv("PLATFORM_WS_QUOTA_GB", "")
	a.applyWorkspaceUsage(ctx, rows, logf)
	if st := a.workspaceStorage(ctx, ref); st["quota"].(int64) != 0 || st["level"] != "ok" {
		t.Fatalf("no quota: %v", st)
	}
	// node default: 1000 bytes -> 850 used incl. trash = warn
	t.Setenv("PLATFORM_WS_QUOTA_GB", "0.000000931322574615478515625")
	if q := wsQuotaDefault(); q != 1000 {
		t.Fatalf("default %d", q)
	}
	if st := a.workspaceStorage(ctx, ref); st["level"] != "warn" {
		t.Fatalf("warn: %v", st)
	}
	// owner override beats the default; clearing goes back
	if err := a.SetWorkspaceQuota(ctx, ref, 840, "owner:admin"); err != nil {
		t.Fatal(err)
	}
	if st := a.workspaceStorage(ctx, ref); st["level"] != "over" || st["quota"].(int64) != 840 {
		t.Fatalf("override: %v", st)
	}
	if err := a.SetWorkspaceQuota(ctx, ref, -1, "centre"); err != nil || a.workspaceQuota(ctx, ref) != 1000 {
		t.Fatalf("clear: %v", err)
	}
	for _, bad := range []struct {
		ref string
		n   int64
	}{{"cb_" + strings.Repeat("0", 24), 5}, {"x", 5}, {ref, WSQuotaMax + 1}} {
		if a.SetWorkspaceQuota(ctx, bad.ref, bad.n, "owner:admin") == nil {
			t.Fatalf("accepted %v", bad)
		}
	}
	// disk alert once on the transition, never repeated
	if len(logs) != 1 || !strings.Contains(logs[0], "ALERT node disk nearly full") || !a.WorkspaceDiskNearlyFull() {
		t.Fatalf("alert %v", logs)
	}
	a.applyWorkspaceUsage(ctx, rows, logf)
	if len(logs) != 1 {
		t.Fatalf("alert repeated %v", logs)
	}
	// report carries storage + disk; the change digest ignores storage
	if err := a.WriteSeatWorkspaces(ctx); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(a.PlatformOrdersDir, seatWorkspacesName))
	var rep struct {
		Disk  map[string]any   `json:"disk"`
		Seats []map[string]any `json:"seats"`
	}
	if json.Unmarshal(b, &rep) != nil || rep.Disk["nearly_full"] != true || len(rep.Seats) != 1 || rep.Seats[0]["storage"] == nil {
		t.Fatalf("report %s", b)
	}
	d1, _ := seatWorkspacesDigest.Load(a)
	wsHygieneRun = func(_ *App, _ context.Context, _ string, _ int64, _ string, _ json.RawMessage) (json.RawMessage, error) {
		return json.RawMessage(`{"state":"ok","used":5,"trash_bytes":0}`), nil
	}
	a.applyWorkspaceUsage(ctx, rows, logf)
	_ = a.WriteSeatWorkspaces(ctx)
	if d2, _ := seatWorkspacesDigest.Load(a); d1 != d2 {
		t.Fatal("usage change counted as a workspace change")
	}
}
