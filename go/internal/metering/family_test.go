package metering

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"openwises/platform/internal/familylimits"
)

func TestFamilyMessages(t *testing.T) {
	for _, c := range []struct {
		fam, win string
		d        time.Duration
		want     string
	}{
		{"claude", "h5", 2 * time.Hour, "Claude's 5-hour allowance is used up; it resets in about 2 hours. / Claude 本 5 小时额度已用完，约 2 小时后恢复。"},
		{"claude", "h5", 90 * time.Minute, "Claude's 5-hour allowance is used up; it resets in about 2 hours. / Claude 本 5 小时额度已用完，约 2 小时后恢复。"},
		{"claude", "h5", 30 * time.Second, "Claude's 5-hour allowance is used up; it resets in about 1 minute. / Claude 本 5 小时额度已用完，约 1 分钟后恢复。"},
		{"codex", "week", 3 * 24 * time.Hour, "Codex's weekly allowance is used up; it resets in about 3 days. / Codex 本周额度已用完，约 3 天后恢复。"},
		{"codex", "week", 47 * time.Hour, "Codex's weekly allowance is used up; it resets in about 47 hours. / Codex 本周额度已用完，约 47 小时后恢复。"},
	} {
		if got := FamilyMessage(c.fam, c.win, c.d); got != c.want {
			t.Errorf("got  %q\nwant %q", got, c.want)
		}
	}
}

type famRig struct {
	m   *Meter
	now time.Time
}

func newFamRig(t *testing.T, mode Mode, caps map[string]familylimits.Allowance) *famRig {
	t.Helper()
	db := newDB(t)
	r := &famRig{now: time.Unix(2_000_000_000, 0)}
	prices := DefaultPrices()
	prices.Set("gpt-test", Price{Input: 1_000_000, Output: 1_000_000})
	r.m = New(mode, db, prices)
	r.m.Now = func() time.Time { return r.now }
	r.m.Limits = DBLimitsNone{}
	r.m.Family = StaticFamilyLimits{1: caps}
	return r
}

// DBLimitsNone: no plan dollar limits.
type DBLimitsNone struct{}

func (DBLimitsNone) Limits(context.Context, int64) ([]Window, error) { return nil, nil }

// spend records one finished non-stream request of cost-ish size.
func (r *famRig) spend(t *testing.T, model string, inputTokens int64, id string) *Refusal {
	t.Helper()
	run, ref := r.m.Begin(context.Background(), 1, model, []byte(`{}`))
	if ref != nil {
		return ref
	}
	run.Response(200, map[string][]string{"Content-Type": {"application/json"}})
	run.Observe([]byte(`{"id":"` + id + `","model":"` + model + `","usage":{"input_tokens":` + itoa(inputTokens) + `,"output_tokens":0}}`))
	run.Finish(context.Background(), OutcomeComplete)
	return nil
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

func TestFamilyWindowRefusesOnlyThatFamily(t *testing.T) {
	// Claude: $1 per 5 hours; opus-4-5 input is $5/MTok -> 100k tokens = $0.50.
	r := newFamRig(t, ModeEnforce, map[string]familylimits.Allowance{"claude": {H5: 1_000_000, Week: 100_000_000}})
	if ref := r.spend(t, "claude-opus-4-5", 100_000, "msg_1"); ref != nil {
		t.Fatal(ref)
	}
	start := r.now
	r.now = r.now.Add(time.Hour)
	if ref := r.spend(t, "claude-opus-4-5", 100_000, "msg_2"); ref != nil {
		t.Fatal(ref)
	}
	r.now = r.now.Add(time.Hour)
	ref := r.spend(t, "claude-opus-4-5", 10, "msg_3")
	if ref == nil || ref.Status != 429 || !strings.Contains(ref.Message, "Claude 本 5 小时额度已用完，约 3 小时后恢复") ||
		!strings.Contains(ref.Message, "Claude's 5-hour allowance is used up; it resets in about 3 hours") || ref.RetryAfter != 3*3600+1 {
		t.Fatalf("refusal: %+v", ref)
	}
	// Codex (no allowance here) keeps working.
	if ref := r.spend(t, "gpt-test", 10, "chatcmpl-1"); ref != nil {
		t.Fatalf("codex refused: %+v", ref)
	}
	// The block ends 5 hours after its first request; the next request
	// starts a new block.
	r.now = start.Add(5 * time.Hour)
	if ref := r.spend(t, "claude-opus-4-5", 10, "msg_4"); ref != nil {
		t.Fatalf("after reset: %+v", ref)
	}
	got, _, _ := familyBlock(context.Background(), r.m.Ledger.DB, 1, "claude", "h5", r.now)
	if !got.Equal(r.now) {
		t.Fatalf("new block start %v want %v", got, r.now)
	}
	us, err := r.m.FamilyUsage(context.Background(), 1)
	if err != nil || len(us) != 2 || us[0].Window != "h5" || us[0].Percent() != 1 || us[1].Window != "week" || us[1].Percent() != 1 {
		t.Fatalf("usage: %+v %v", us, err)
	}
}

func TestFamilyShadowNeverRefuses(t *testing.T) {
	r := newFamRig(t, ModeShadow, map[string]familylimits.Allowance{"claude": {H5: 1}})
	for i, id := range []string{"msg_a", "msg_b"} {
		if ref := r.spend(t, "claude-opus-4-5", 1000, id); ref != nil {
			t.Fatalf("shadow refused #%d", i)
		}
	}
}

func TestFamilyStreamCut(t *testing.T) {
	r := newFamRig(t, ModeEnforce, map[string]familylimits.Allowance{"claude": {Week: 10_000}}) // $0.01 per week
	run, ref := r.m.Begin(context.Background(), 1, "claude-opus-4-5", []byte(`{}`))
	if ref != nil {
		t.Fatal(ref)
	}
	run.Response(200, map[string][]string{"Content-Type": {"text/event-stream"}})
	start := `event: message_start` + "\n" + `data: {"type":"message_start","message":{"id":"msg_s","model":"claude-opus-4-5","usage":{"input_tokens":1000,"output_tokens":1}}}` + "\n\n"
	if cut := run.Observe([]byte(start)); cut != nil {
		t.Fatal("cut at $0.005")
	}
	delta := `event: content_block_delta` + "\n" + `data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"` + strings.Repeat("x", 4000) + `"}}` + "\n\n"
	cut := run.Observe([]byte(delta))
	if cut == nil || !strings.Contains(cut.Message, "Claude 本周额度已用完，约 7 天后恢复") {
		t.Fatalf("cut: %+v", cut)
	}
	if e := run.Finish(context.Background(), OutcomeComplete); e.Outcome != OutcomeCut {
		t.Fatal(e.Outcome)
	}
}

func TestFileFamilyLimitsReload(t *testing.T) {
	db := newDB(t)
	for _, q := range []string{`CREATE TABLE users(id INTEGER PRIMARY KEY, plan_id INTEGER)`, `INSERT INTO users VALUES(1, 7)`, `INSERT INTO users VALUES(2, NULL)`} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	path := filepath.Join(t.TempDir(), "limits.json")
	now := time.Unix(2_000_000_000, 0)
	f := &FileFamilyLimits{DB: db, Path: path, Now: func() time.Time { return now }}
	ctx := context.Background()
	if c, err := f.FamilyLimits(ctx, 1); err != nil || c != nil {
		t.Fatalf("no file: %v %v", c, err)
	}
	write := func(s string, mod time.Time) {
		if err := os.WriteFile(path, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
		_ = os.Chtimes(path, mod, mod)
	}
	write(`{"schema_version":1,"plans":{"7":{"claude":{"h5":"5","week":"50"}}}}`, now)
	now = now.Add(3 * time.Second)
	c, _ := f.FamilyLimits(ctx, 1)
	if c["claude"] != (familylimits.Allowance{H5: 5_000_000, Week: 50_000_000}) {
		t.Fatalf("loaded: %+v", c)
	}
	if c, _ := f.FamilyLimits(ctx, 2); c != nil {
		t.Fatal("user without plan")
	}
	// A broken rewrite keeps the previous limits; a good one replaces them.
	write(`{"schema_version":1,"plans":`, now.Add(time.Second))
	now = now.Add(3 * time.Second)
	if c, _ := f.FamilyLimits(ctx, 1); c["claude"].H5 != 5_000_000 {
		t.Fatal("broken file dropped the limits")
	}
	write(`{"schema_version":1,"plans":{"7":{"codex":{"week":"9"}}}}`, now.Add(2*time.Second))
	now = now.Add(3 * time.Second)
	c, _ = f.FamilyLimits(ctx, 1)
	if _, ok := c["claude"]; ok || c["codex"].Week != 9_000_000 {
		t.Fatalf("reloaded: %+v", c)
	}
	os.Remove(path)
	now = now.Add(3 * time.Second)
	if c, _ := f.FamilyLimits(ctx, 1); c != nil {
		t.Fatal("removed file still applies")
	}
}

func TestPricesReload(t *testing.T) {
	path := filepath.Join(t.TempDir(), "prices.json")
	now := time.Unix(2_000_000_000, 0)
	m := New(ModeShadow, newDB(t), nil)
	m.Now = func() time.Time { return now }
	m.PricesPath = path
	if _, ok := m.pricesTable().Lookup("gpt-test"); ok {
		t.Fatal("price without file")
	}
	if err := os.WriteFile(path, []byte(`{"models":{"gpt-test":{"input":"1","output":"2"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	now = now.Add(3 * time.Second)
	if p, ok := m.pricesTable().Lookup("gpt-test"); !ok || p.Output != 2_000_000 {
		t.Fatalf("reload: %+v %v", p, ok)
	}
	_ = os.WriteFile(path, []byte(`{"models":`), 0o600)
	_ = os.Chtimes(path, now.Add(time.Minute), now.Add(time.Minute))
	now = now.Add(3 * time.Second)
	if p, ok := m.pricesTable().Lookup("gpt-test"); !ok || p.Output != 2_000_000 {
		t.Fatal("bad file replaced the prices")
	}
}

func TestFamilyUsageDBPercent(t *testing.T) {
	r := newFamRig(t, ModeEnforce, map[string]familylimits.Allowance{"claude": {H5: 1_000_000}})
	if ref := r.spend(t, "claude-opus-4-5", 80_000, "msg_p"); ref != nil { // $0.40
		t.Fatal(ref)
	}
	us, err := FamilyUsageDB(context.Background(), r.m.Ledger.DB, 1, map[string]familylimits.Allowance{"claude": {H5: 1_000_000}}, r.now)
	if err != nil || len(us) != 1 || us[0].Percent() != 40 || !us[0].ResetsAt.Equal(r.now.Add(5*time.Hour)) {
		t.Fatalf("%+v %v", us, err)
	}
}
