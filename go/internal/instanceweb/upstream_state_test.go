package instanceweb

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"openwises/platform/internal/upstreamseats"
)

func TestUpstreamStateReport(t *testing.T) {
	var accounts string
	var calls []string
	a := seatPolicyRig(t, &accounts, &calls)
	ctx := context.Background()
	a.PlatformOrdersDir = t.TempDir()
	now := a.Now()
	rs := now.Add(48 * time.Hour).Format(time.RFC3339)
	accounts = fmt.Sprintf(`[{"agent":"claude","user":"lucy@example.com","plan":"default_claude_max_20x","on":true,"readAt":%q,"windows":[{"name":"5 hours","used":40,"resetsAt":%q},{"name":"7 days","used":36,"resetsAt":%q}]},`+
		`{"agent":"codex","user":"bob@example.com","plan":"pro","on":true,"readAt":%q,"windows":[{"name":"7 days","used":100,"resetsAt":%q}]},`+
		`{"agent":"codex","user":"old@example.com","plan":"plus","lapsed":"refresh failed","windows":[]}]`,
		now.Format(time.RFC3339), rs, rs, now.Format(time.RFC3339), rs)
	if err := a.WriteUpstreamState(ctx); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(a.PlatformOrdersDir, upstreamStateName))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "@") {
		t.Fatalf("e-mail in the report: %s", raw)
	}
	var doc struct {
		Upstream []upstreamStateRow `json:"upstream"`
	}
	if json.Unmarshal(raw, &doc) != nil || len(doc.Upstream) != 3 {
		t.Fatalf("report: %s", raw)
	}
	by := map[string]upstreamStateRow{}
	for _, r := range doc.Upstream {
		by[r.Family+":"+r.Tier+":"+r.Status] = r
	}
	c, ok := by["claude:ultra:ok"]
	if !ok || *c.H5Used != 40 || *c.WeekUsed != 36 || c.WeekReset != now.Add(48*time.Hour).Unix() || c.Ref != upstreamRef("claude", "lucy@example.com") {
		t.Fatalf("claude row: %+v (%s)", c, raw)
	}
	if x, ok := by["codex:pro:exhausted"]; !ok || x.Until != now.Add(48*time.Hour).Unix() {
		t.Fatalf("codex exhausted row: %s", raw)
	}
	if _, ok := by["codex:plus:needs_login"]; !ok {
		t.Fatalf("lapsed row: %s", raw)
	}
	first := c.ChangedAt
	a.Now = func() time.Time { return now.Add(10 * time.Minute) }
	gwaSeats(a).at = time.Time{}
	if err := a.WriteUpstreamState(ctx); err != nil {
		t.Fatal(err)
	}
	raw, _ = os.ReadFile(filepath.Join(a.PlatformOrdersDir, upstreamStateName))
	_ = json.Unmarshal(raw, &doc)
	for _, r := range doc.Upstream {
		if r.Family == "claude" && r.ChangedAt != first {
			t.Fatalf("changed_at moved without a change: %d -> %d", first, r.ChangedAt)
		}
	}
}

func TestUpstreamStateReportsBareMaxAndDeclaredTier(t *testing.T) {
	var accounts string
	var calls []string
	a := seatPolicyRig(t, &accounts, &calls)
	ctx := context.Background()
	a.PlatformOrdersDir = t.TempDir()
	now := a.Now()
	rs := now.Add(48 * time.Hour).Format(time.RFC3339)
	// Case 1: gateway reports empty plan (pilot node Claude) + bare "max" (ambiguous).
	accounts = fmt.Sprintf(`[{"agent":"claude","user":"seat1@example.com","plan":"","on":true,"readAt":%q,"windows":[{"name":"7 days","used":12,"resetsAt":%q}]},`+
		`{"agent":"claude","user":"baremax@example.com","plan":"max","on":true,"readAt":%q,"windows":[{"name":"7 days","used":10,"resetsAt":%q}]}]`,
		now.Format(time.RFC3339), rs, now.Format(time.RFC3339), rs)
	// Owner declares seat1@example.com as claude-max-5x (as on /admin/upstreams/seats).
	seat1Ref := upstreamRef("claude", "seat1@example.com")
	if err := a.Store.KVSet(ctx, upstreamseats.DeclaredKey, fmt.Sprintf(`{%q:"claude-max-5x"}`, seat1Ref), now.Unix()); err != nil {
		t.Fatal(err)
	}
	if err := a.WriteUpstreamState(ctx); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(a.PlatformOrdersDir, upstreamStateName))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Upstream []upstreamStateRow `json:"upstream"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil || len(doc.Upstream) != 2 {
		t.Fatalf("report: %s", raw)
	}
	byRef := map[string]upstreamStateRow{}
	for _, r := range doc.Upstream {
		byRef[r.Ref] = r
	}
	if got := byRef[seat1Ref].Tier; got != "max_5x" {
		t.Fatalf("declared empty-plan claude tier = %q, want max_5x (%s)", got, raw)
	}
	bareRef := upstreamRef("claude", "baremax@example.com")
	if got := byRef[bareRef].Tier; got != "max_5x" {
		t.Fatalf("bare max claude tier = %q, want max_5x (%s)", got, raw)
	}
	// Owner overrides bare "max" to claude-ultra -> must report "ultra".
	if err := a.Store.KVSet(ctx, upstreamseats.DeclaredKey, fmt.Sprintf(`{%q:"claude-max-5x",%q:"claude-ultra"}`, seat1Ref, bareRef), now.Unix()); err != nil {
		t.Fatal(err)
	}
	gwaSeats(a).at = time.Time{}
	if err := a.WriteUpstreamState(ctx); err != nil {
		t.Fatal(err)
	}
	raw, _ = os.ReadFile(filepath.Join(a.PlatformOrdersDir, upstreamStateName))
	_ = json.Unmarshal(raw, &doc)
	for _, r := range doc.Upstream {
		if r.Ref == bareRef && r.Tier != "ultra" {
			t.Fatalf("declared ultra over bare max = %q, want ultra (%s)", r.Tier, raw)
		}
	}
}
