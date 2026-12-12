package instanceweb

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"openwises/platform/internal/metering"
)

func TestFamilyLimitsFileAndSeatUsage(t *testing.T) {
	a := publicOffersApp(t)
	ctx := context.Background()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := a.Store.DB.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	exec("UPDATE plans SET models='claude-*' WHERE id=2")
	exec("INSERT INTO users(id,username,email,status,plan_id,expires_at,password_hash,created_at) VALUES(2,'bob','','active',1,9999999999,'MOCK_HASH_123456',1)")
	exec("INSERT INTO users(id,username,email,status,plan_id,expires_at,password_hash,created_at) VALUES(3,'carol','','suspended',1,9999999999,'MOCK_HASH_123456',1)")
	gwaSeatMu.Lock()
	gwaSeatSrc[a] = &gwaSeatSource{run: func(context.Context) (string, error) {
		return `[{"agent":"claude","user":"alice@example.com","plan":"max"},{"agent":"codex","user":"bob@example.com","plan":"pro"}]`, nil
	}}
	gwaSeatMu.Unlock()
	t.Cleanup(func() { gwaWireSeats(a, nil) })
	dir := t.TempDir()
	a.ModproxyLimitsPath = filepath.Join(dir, "modproxy-limits.json")
	a.PlatformOrdersDir = filepath.Join(dir, "orders")
	if err := os.MkdirAll(a.PlatformOrdersDir, 0o700); err != nil {
		t.Fatal(err)
	}
	// The sharer overrode plan 1's Codex weekly allowance on the main site.
	if _, err := a.ComputeFamilyLimits(ctx); err != nil { // creates market_plans
		t.Fatal(err)
	}
	exec(`INSERT INTO market_plans(ref,plan_id,seats,ai_category,limits,updated_at) VALUES('np_0000000000000001',1,3,'',?,1)`, `{"codex":{"week":"25"}}`)
	caps, err := a.WriteFamilyLimits(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// Claude: Max (counted 5x: $20 / $300) for 2 active seats (alice, bob);
	// Codex: Pro ($30 / $400) for 1 (bob). 30 days = week × 30/7.
	raw, _ := os.ReadFile(a.ModproxyLimitsPath)
	want := `{"schema_version":1,"plans":{"1":{"claude":{"d30":"642.857142","h5":"10","week":"150"},"codex":{"d30":"1714.285714","h5":"30","week":"25"}},` +
		`"2":{"claude":{"d30":"642.857142","h5":"10","week":"150"}},"3":{"claude":{"d30":"642.857142","h5":"10","week":"150"},"codex":{"d30":"1714.285714","h5":"30","week":"400"}},` +
		`"4":{"claude":{"d30":"642.857142","h5":"10","week":"150"},"codex":{"d30":"1714.285714","h5":"30","week":"400"}},"5":{"claude":{"d30":"642.857142","h5":"10","week":"150"},"codex":{"d30":"1714.285714","h5":"30","week":"400"}},` +
		`"6":{"claude":{"d30":"642.857142","h5":"10","week":"150"},"codex":{"d30":"1714.285714","h5":"30","week":"400"}}}}` + "\n"
	if string(raw) != want {
		t.Fatalf("limits file:\n%s\nwant\n%s", raw, want)
	}
	if st, _ := os.Stat(a.ModproxyLimitsPath); st.Mode().Perm() != 0o600 {
		t.Fatal("mode", st.Mode())
	}
	old := time.Unix(1_000_000_000, 0)
	_ = os.Chtimes(a.ModproxyLimitsPath, old, old)
	if _, err := a.WriteFamilyLimits(ctx); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(a.ModproxyLimitsPath); !st.ModTime().Equal(old) {
		t.Fatal("unchanged limits rewritten")
	}
	// No market_seats table yet: no usage file.
	if err := a.WriteSeatUsage(ctx, caps); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(a.PlatformOrdersDir, "usage.json")); !os.IsNotExist(err) {
		t.Fatal("usage file without market seats")
	}
	exec(`CREATE TABLE market_seats(seat_ref TEXT PRIMARY KEY,buyer_ref TEXT NOT NULL,user_id INTEGER NOT NULL,secret TEXT NOT NULL,created_at INTEGER NOT NULL)`)
	exec(`INSERT INTO market_seats VALUES('sco_0123456789abcdef0123456789abcdef','cb_000000000000000000000000',1,'s',1)`)
	if err := (metering.Ledger{DB: a.Store.DB}).EnsureSchema(ctx); err != nil {
		t.Fatal(err)
	}
	now := a.Now()
	exec(`INSERT INTO metering_family_windows VALUES(1,'claude','h5',?)`, now.Add(-time.Hour).Unix())
	exec(`INSERT INTO metering_ledger(request_id,user_id,model,input_tokens,output_tokens,cache_read_tokens,cache_write_5m_tokens,
cache_write_1h_tokens,cost_micros,final,outcome,status,created_at) VALUES('msg_u',1,'claude-opus-4-5',1,1,0,0,0,4000000,1,'complete',200,?)`, now.Add(-30*time.Minute).Unix())
	if err := a.WriteSeatUsage(ctx, caps); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(filepath.Join(a.PlatformOrdersDir, "usage.json"))
	wantUsage := fmt.Sprintf(`{"schema_version":1,"seats":[{"seat_ref":"sco_0123456789abcdef0123456789abcdef","usage":{"claude":{"h5":40,"h5_reset":%d,"week":0}},"last_active":%d,"conv_24h":1}]}`+"\n",
		now.Add(4*time.Hour).Unix(), now.Add(-30*time.Minute).Unix())
	if string(got) != wantUsage {
		t.Fatalf("usage: %s", got)
	}
	// unchanged report: the file is still refreshed (the agent sends only fresh files)
	up := filepath.Join(a.PlatformOrdersDir, "usage.json")
	stale := time.Now().Add(-2 * time.Hour)
	os.Chtimes(up, stale, stale)
	if err := a.WriteSeatUsage(ctx, caps); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(up); time.Since(st.ModTime()) > time.Minute {
		t.Fatalf("unchanged usage file not refreshed: %v", st.ModTime())
	}
}
