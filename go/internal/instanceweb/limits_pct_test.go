package instanceweb

// Native percent allowances (c90 node lane): node-config plans may carry
// optional limits_pct ({family:{h5,week}} in 0..100). The node validates
// and persists limits_pct in market_plans and computes per-seat micro-USD
// limits directly from its live upstream capacity (rescaling immediately
// when upstream accounts change, without waiting for a centre round-trip).

import (
	"context"
	"math"
	"path/filepath"
	"testing"

	"openwises/platform/internal/familylimits"
)

func TestApplyNodeConfigLimitsPctAndNativeEnforcement(t *testing.T) {
	a := nodeApp(t)
	ctx := context.Background()
	setPlanVisibility(t, a, "entrance")

	// Start with 1 Claude Max (5x) account and 1 Codex Pro account.
	rawAccts := `[{"agent":"claude","user":"alice@example.com","plan":"max"},{"agent":"codex","user":"bob@example.com","plan":"pro"}]`
	gwaSeatMu.Lock()
	gwaSeatSrc[a] = &gwaSeatSource{run: func(context.Context) (string, error) { return rawAccts, nil }}
	gwaSeatMu.Unlock()
	t.Cleanup(func() { gwaWireSeats(a, nil) })

	// Apply a plan with limits_pct (Claude 25% h5 / 30% week, Codex 40% week)
	// AND stale dollar limits to confirm native percent wins when capacity is known.
	plan := `{"ref":"np_00000000000000d1","plan_id":0,"name":"Pct Plan","ai_category":"Claude · Codex","seats":2,"price_minor":2000,"currency":"USD","period":"month","enabled":true,"limits":{"claude":{"h5":"1","week":"2"},"codex":{"week":"3"}},"limits_pct":{"claude":{"h5":25,"week":30},"codex":{"week":40}}}`
	writeNodeDoc(t, a, nodeDoc(10, plan))
	if applied, err := a.ApplyNodeConfig(ctx); err != nil || !applied {
		t.Fatalf("apply valid limits_pct: %v %v", applied, err)
	}
	mp, err := a.Store.Row(ctx, "SELECT plan_id, limits_pct FROM market_plans WHERE ref='np_00000000000000d1'")
	if err != nil || mp == nil {
		t.Fatalf("market_plans row: %v %v", mp, err)
	}
	planID, _ := toInt64(mp["plan_id"])

	got, err := a.ComputeFamilyLimits(ctx)
	if err != nil {
		t.Fatal(err)
	}
	claudeCap := familylimits.DefaultCapacity["claude-max-5x"]
	codexCap := familylimits.DefaultCapacity["codex-pro"]
	wantClaudeH5 := int64(math.Round(float64(claudeCap.H5) * 25 / 100))
	wantClaudeW := int64(math.Round(float64(claudeCap.Week) * 30 / 100))
	wantCodexW := int64(math.Round(float64(codexCap.Week) * 40 / 100))
	if got[planID]["claude"].H5 != wantClaudeH5 || got[planID]["claude"].Week != wantClaudeW {
		t.Fatalf("claude native pct: got %+v, want h5=%d week=%d", got[planID]["claude"], wantClaudeH5, wantClaudeW)
	}
	if got[planID]["codex"].Week != wantCodexW {
		t.Fatalf("codex native pct: got %+v, want week=%d", got[planID]["codex"], wantCodexW)
	}

	// Add a second Claude Max account locally: limits must double immediately
	// without applying a new node-config.json!
	rawAccts = `[{"agent":"claude","user":"alice@example.com","plan":"max"},{"agent":"claude","user":"carol@example.com","plan":"max"},{"agent":"codex","user":"bob@example.com","plan":"pro"}]`
	gwaSeatMu.Lock()
	gwaSeatSrc[a] = &gwaSeatSource{run: func(context.Context) (string, error) { return rawAccts, nil }}
	gwaSeatMu.Unlock()
	got2, err := a.ComputeFamilyLimits(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got2[planID]["claude"].H5 != wantClaudeH5*2 || got2[planID]["claude"].Week != wantClaudeW*2 {
		t.Fatalf("claude rescaled native pct: got %+v, want h5=%d week=%d", got2[planID]["claude"], wantClaudeH5*2, wantClaudeW*2)
	}

	// When upstream capacity is unavailable, fall back to dollar limits.
	gwaWireSeats(a, nil)
	gotFallback, err := a.ComputeFamilyLimits(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if gotFallback[planID]["claude"].H5 != 1_000_000 || gotFallback[planID]["claude"].Week != 2_000_000 {
		t.Fatalf("fallback to dollar limits: got %+v", gotFallback[planID]["claude"])
	}

	// Invalid limits_pct values are strictly rejected.
	for i, bad := range []string{
		`{"ref":"np_00000000000000d2","plan_id":0,"name":"bad family","ai_category":"Claude","seats":1,"price_minor":1000,"currency":"USD","period":"month","enabled":true,"limits":{},"limits_pct":{"gemini":{"week":30}}}`,
		`{"ref":"np_00000000000000d3","plan_id":0,"name":"bad window","ai_category":"Claude","seats":1,"price_minor":1000,"currency":"USD","period":"month","enabled":true,"limits":{},"limits_pct":{"claude":{"d30":30}}}`,
		`{"ref":"np_00000000000000d4","plan_id":0,"name":"zero pct","ai_category":"Claude","seats":1,"price_minor":1000,"currency":"USD","period":"month","enabled":true,"limits":{},"limits_pct":{"claude":{"h5":0}}}`,
		`{"ref":"np_00000000000000d5","plan_id":0,"name":"over 100","ai_category":"Claude","seats":1,"price_minor":1000,"currency":"USD","period":"month","enabled":true,"limits":{},"limits_pct":{"claude":{"week":100.5}}}`,
		`{"ref":"np_00000000000000d6","plan_id":0,"name":"negative","ai_category":"Claude","seats":1,"price_minor":1000,"currency":"USD","period":"month","enabled":true,"limits":{},"limits_pct":{"claude":{"h5":-5}}}`,
	} {
		writeNodeDoc(t, a, nodeDoc(int64(20+i), bad))
		if applied, err := a.ApplyNodeConfig(ctx); err == nil || applied {
			t.Fatalf("bad case %d applied: %v %v", i, applied, err)
		}
	}
}

func TestNodeTablesAddsLimitsPctColumn(t *testing.T) {
	a := nodeApp(t)
	ctx := context.Background()
	if _, err := a.Store.DB.ExecContext(ctx, `DROP TABLE IF EXISTS market_plans`); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Store.DB.ExecContext(ctx, `CREATE TABLE market_plans(ref TEXT PRIMARY KEY, plan_id INTEGER NOT NULL, seats INTEGER NOT NULL, ai_category TEXT NOT NULL DEFAULT '', limits TEXT NOT NULL DEFAULT '', updated_at INTEGER NOT NULL, max_seats INTEGER NOT NULL DEFAULT 0)`); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Store.DB.ExecContext(ctx, `INSERT INTO market_plans(ref,plan_id,seats,ai_category,limits,updated_at,max_seats) VALUES('np_00000000000000f1',1,2,'Claude','',1,4)`); err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(a.Settings.DataDir, "platform.db")
	if _, err := EnsureNodeTables(ctx, dbPath); err != nil {
		t.Fatalf("EnsureNodeTables: %v", err)
	}
	row, err := a.Store.Row(ctx, `SELECT limits_pct FROM market_plans WHERE ref='np_00000000000000f1'`)
	if err != nil || row == nil || pyStr(row["limits_pct"]) != "" {
		t.Fatalf("limits_pct column missing or unexpected: %v %v", row, err)
	}
}
