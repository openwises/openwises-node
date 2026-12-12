package metering

import (
	"context"
	"database/sql"
	"path/filepath"
	"strings"
	"testing"
	"time"

	_ "modernc.org/sqlite"
)

func TestDefaultPricesAndNormalize(t *testing.T) {
	p := DefaultPrices()
	for _, m := range []string{"claude-opus-5-5", "anthropic/claude-opus-5-5", "Claude-Opus-5-5[1m]", "claude-opus-5-5@20260101",
		"anthropic.claude-opus-5-5"} {
		got, ok := p.Lookup(m)
		if !ok || got != (Price{Input: 4e6, Output: 20e6, CacheRead: 0.2e6, CacheWrite5m: 5e6, CacheWrite1h: 8e6}) {
			t.Errorf("%s: %+v %v", m, got, ok)
		}
	}
	if _, ok := p.Lookup("deepseek-chat"); ok {
		t.Fatal("other vendors have no built-in price")
	}
	if g, _ := p.Lookup("claude-haiku-4-5-20251001"); g.Input != 1e6 {
		t.Fatal(g)
	}
}

func TestCostRoundsUpOnceAndKeepsSubCent(t *testing.T) {
	p := Price{Input: 3e6, Output: 15e6, CacheRead: 300_000}
	if c := p.Cost(Usage{Input: 1}); c != 3 {
		t.Fatal(c)
	}
	if c := p.Cost(Usage{CacheRead: 1}); c != 1 { // 0.3 micro-dollars -> 1
		t.Fatal(c)
	}
	if c := p.Cost(Usage{CacheRead: 10}); c != 3 {
		t.Fatal(c)
	}
	// 1000 tiny requests are never metered as zero
	var sum int64
	for i := 0; i < 1000; i++ {
		sum += p.Cost(Usage{Input: 1, Output: 1})
	}
	if sum != 18000 {
		t.Fatal(sum)
	}
}

func TestPriceFile(t *testing.T) {
	tab, err := ParsePrices([]byte(`{"models":{"gpt-6.1-sol":{"input":"1.25","output":10,"cache_read":"0.125"}},
"prefixes":{"deepseek-":{"input":"0.27","output":"1.1"},"deepseek-r":{"input":"0.55","output":"2.19"}}}`))
	if err != nil {
		t.Fatal(err)
	}
	g, ok := tab.Lookup("openai/gpt-6.1-sol")
	if !ok || g != (Price{Input: 1_250_000, Output: 10e6, CacheRead: 125_000, CacheWrite5m: 1_250_000, CacheWrite1h: 1_250_000}) {
		t.Fatal(g)
	}
	if g, _ := tab.Lookup("deepseek-r2"); g.Input != 550_000 {
		t.Fatal("longest prefix wins", g)
	}
	if g, _ := tab.Lookup("deepseek-chat"); g.Input != 270_000 || g.CacheRead != 270_000 {
		t.Fatal(g)
	}
	if _, ok := tab.Lookup("claude-sonnet-5"); !ok {
		t.Fatal("defaults kept")
	}
	for _, bad := range []string{`{"models":{"x":{"input":"0.0000001","output":"1"}}}`, `{"models":{"x":{"input":"-1","output":"1"}}}`,
		`{"models":{"x":{"output":"1"}}}`, `{"models":{"x":{"input":"1","output":"1","cache":"1"}}}`, `{"model":{}}`} {
		if _, err := ParsePrices([]byte(bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

func TestParseResponseShapes(t *testing.T) {
	cases := []struct {
		body string
		want Usage
		id   string
	}{
		{`{"id":"msg_1","usage":{"input_tokens":10,"output_tokens":5,"cache_read_input_tokens":7,"cache_creation_input_tokens":3}}`,
			Usage{Input: 10, Output: 5, CacheRead: 7, CacheWrite5m: 3}, "msg_1"},
		{`{"id":"chatcmpl-1","usage":{"prompt_tokens":100,"completion_tokens":20,"prompt_tokens_details":{"cached_tokens":40}}}`,
			Usage{Input: 60, Output: 20, CacheRead: 40}, "chatcmpl-1"},
		{`{"id":"resp_1","usage":{"input_tokens":100,"output_tokens":9,"input_tokens_details":{"cached_tokens":90}}}`,
			Usage{Input: 10, Output: 9, CacheRead: 90}, "resp_1"},
		{`{"type":"response.completed","response":{"id":"resp_2","usage":{"input_tokens":5,"output_tokens":1,"input_tokens_details":{"cached_tokens":0}}}}`,
			Usage{Input: 5, Output: 1}, "resp_2"},
	}
	for _, c := range cases {
		u, id, _, ok := ParseResponse([]byte(c.body))
		if !ok || u != c.want || id != c.id {
			t.Errorf("%s: %+v %s %v", c.body, u, id, ok)
		}
	}
	if _, _, _, ok := ParseResponse([]byte(`{"error":{"message":"x"}}`)); ok {
		t.Fatal("error body has no usage")
	}
}

func TestStreamSplitAcrossReads(t *testing.T) {
	stream := "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_9\",\"model\":\"m\",\"usage\":{\"input_tokens\":50,\"output_tokens\":1}}}\n\n" +
		"data: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"abcdef\"}}\r\n\r\n" +
		"data: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":30}}\n\n"
	var s streamState
	for i := 0; i < len(stream); i += 7 {
		s.feed([]byte(stream[i:min(i+7, len(stream))]))
	}
	u, est := s.current(999)
	if est || u != (Usage{Input: 50, Output: 30}) || s.id != "msg_9" {
		t.Fatalf("%+v %v %q", u, est, s.id)
	}
	var cut streamState
	cut.feed([]byte(stream[:strings.Index(stream, "data: {\"type\":\"message_delta")]))
	u, est = cut.current(999)
	if !est || u.Input != 50 || u.Output != 1+2 {
		t.Fatalf("cut: %+v %v", u, est)
	}
	var chat streamState
	chat.feed([]byte("data: {\"id\":\"c\",\"choices\":[{\"delta\":{\"content\":\"hello world\"}}]}\n\n"))
	if u, est := chat.current(400); !est || u.Input != 400 || u.Output != 4 {
		t.Fatalf("chat without usage: %+v", u)
	}
}

func newDB(t *testing.T) *sql.DB {
	db, err := sql.Open("sqlite", "file:"+filepath.Join(t.TempDir(), "m.db")+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if err := (Ledger{DB: db}).EnsureSchema(context.Background()); err != nil {
		t.Fatal(err)
	}
	return db
}

func TestLedgerRecordOnce(t *testing.T) {
	l := Ledger{DB: newDB(t)}
	ctx := context.Background()
	at := time.Unix(2_000_000_000, 0)
	e := Entry{RequestID: "msg_a", UserID: 1, Model: "m", Cost: 500, Final: false, Outcome: OutcomeCancelled, At: at}
	if d, _ := l.Record(ctx, e); d != 500 {
		t.Fatal(d)
	}
	if d, _ := l.Record(ctx, e); d != 0 {
		t.Fatal("repeat counted", d)
	}
	e.Cost, e.Final, e.Outcome = 420, true, OutcomeComplete // the final count corrects the estimate
	if d, _ := l.Record(ctx, e); d != -80 {
		t.Fatal(d)
	}
	e.Cost, e.Final = 900, false // a later estimate never replaces a final
	if d, _ := l.Record(ctx, e); d != 0 {
		t.Fatal(d)
	}
	other := e
	other.UserID = 2
	if _, err := l.Record(ctx, other); err == nil {
		t.Fatal("id reused across users")
	}
	spent, oldest, err := l.Spent(ctx, 1, at.Add(-time.Hour))
	if err != nil || spent != 420 || !oldest.Equal(at) {
		t.Fatal(spent, oldest, err)
	}
	if s, _, _ := l.Spent(ctx, 1, at); s != 0 {
		t.Fatal("window excludes rows at its start", s)
	}
}

func TestDBLimitsUserOverridesPlan(t *testing.T) {
	db := newDB(t)
	for _, q := range []string{
		`CREATE TABLE plans(id INTEGER PRIMARY KEY, win5h_cost REAL, day_cost REAL, week_cost REAL, month_cost REAL)`,
		`CREATE TABLE users(id INTEGER PRIMARY KEY, plan_id INTEGER, win5h_cost REAL, day_cost REAL, week_cost REAL, month_cost REAL)`,
		`INSERT INTO plans VALUES(1, 2.5, NULL, 20, 60)`,
		`INSERT INTO users VALUES(1, 1, NULL, 4, 0, NULL)`,
		`INSERT INTO users VALUES(2, NULL, NULL, NULL, NULL, NULL)`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	ws, err := DBLimits{DB: db}.Limits(context.Background(), 1)
	if err != nil {
		t.Fatal(err)
	}
	want := []Window{{"5h", 5 * time.Hour, 2_500_000}, {"day", 24 * time.Hour, 4_000_000},
		{"week", 7 * 24 * time.Hour, 20_000_000}, {"month", 30 * 24 * time.Hour, 60_000_000}}
	if len(ws) != len(want) {
		t.Fatal(ws)
	}
	for i := range ws {
		if ws[i] != want[i] {
			t.Fatal(ws)
		}
	}
	if ws, _ := (DBLimits{DB: db}).Limits(context.Background(), 2); len(ws) != 0 {
		t.Fatal(ws)
	}
}

func TestFormatAndText(t *testing.T) {
	if FormatUSD(3_000_405, true) != "$3.01" || FormatUSD(3_000_405, false) != "$3.00" || FormatUSD(0, true) != "$0.00" ||
		FormatUSD(1, true) != "$0.01" {
		t.Fatal()
	}
	w := WindowUsage{Period: "5h", Spent: 1, Cap: 0}
	if w.Text("en") != "Last 5 hours: $0.01 used (no limit)" || w.Text("zh-CN") != "近 5 小时：已用 $0.01（无额度上限）" {
		t.Fatal(w.Text("en"), w.Text("zh"))
	}
	if m, err := ParseMode("Enforce"); err != nil || m != ModeEnforce {
		t.Fatal(m, err)
	}
	if _, err := ParseMode("on"); err == nil {
		t.Fatal("unknown mode accepted")
	}
}

func TestDefaultPricesOfficial20261111(t *testing.T) {
	p := DefaultPrices()
	want := map[string]Price{
		"claude-sonnet-5-5": {Input: 2e6, Output: 10e6, CacheRead: 100_000, CacheWrite5m: 2_500_000, CacheWrite1h: 4e6},
		"claude-fable-5-2":  {Input: 8e6, Output: 40e6, CacheRead: 200_000, CacheWrite5m: 10e6, CacheWrite1h: 16e6},
	}
	for m, w := range want {
		if g, ok := p.Lookup(m); !ok || g != w {
			t.Errorf("%s: %+v", m, g)
		}
	}
	for m, w := range map[string][3]int64{
		"gpt-6.1-sol": {2e6, 10e6, 100_000}, "gpt-6-astra": {10e6, 50e6, 1e6}, "gpt-6.1-terra": {1e6, 5e6, 50_000},
		"gpt-6-sol": {2e6, 10e6, 200_000}, "gpt-6-luna": {100_000, 500_000, 10_000}, "gpt-5.6-sol": {4e6, 20e6, 400_000},
		"gpt-5.6-terra": {2e6, 12e6, 200_000}, "gpt-5.6-luna": {200_000, 1_200_000, 20_000},
	} {
		g, ok := p.Lookup("openai/" + m)
		if !ok || g.Input != w[0] || g.Output != w[1] || g.CacheRead != w[2] || g.CacheWrite5m != w[0] ||
			g.LongAbove != 272_000 || g.LongInput != 2*w[0] || g.LongOutput != w[1]*3/2 || g.LongCacheRead != 2*w[2] {
			t.Errorf("%s: %+v", m, g)
		}
	}
}

func TestLongContextTier(t *testing.T) {
	h, _ := DefaultPrices().Lookup("claude-haiku-5-5")
	// at the threshold: base rates (0.10 in, 0.50 out, 0.01 read)
	if c := h.Cost(Usage{Input: 50_000, CacheRead: 50_000, Output: 1_000_000}); c != 5_000+500+500_000 {
		t.Fatal(c)
	}
	// one token over: the whole request at 0.50 / 2.50 / 0.05 / 0.625 / 1
	if c := h.Cost(Usage{Input: 50_001, CacheRead: 50_000, Output: 1_000_000}); c != 25_001+2_500+2_500_000 {
		t.Fatal(c)
	}
	if c := h.Cost(Usage{CacheWrite5m: 100_001, CacheWrite1h: 1}); c != 62_501+1 {
		t.Fatal(c)
	}
	g, _ := DefaultPrices().Lookup("gpt-6.1-sol")
	if c := g.Cost(Usage{Input: 272_000, Output: 1000}); c != 544_000+10_000 {
		t.Fatal(c)
	}
	if c := g.Cost(Usage{Input: 200_000, CacheRead: 72_001, Output: 1000}); c != 800_000+14_401+15_000 {
		t.Fatal(c)
	}
}

func TestPriceFileLongTier(t *testing.T) {
	tab, err := ParsePrices([]byte(`{"models":{"m-1":{"input":"1","output":"2","long_above":1000,"long_input":"3","long_output":"4"},
"claude-haiku-5-5":{"input":"0.2","output":"1"}}}`))
	if err != nil {
		t.Fatal(err)
	}
	g, _ := tab.Lookup("m-1")
	if g.LongAbove != 1000 || g.LongInput != 3e6 || g.LongOutput != 4e6 || g.LongCacheRead != 3e6 || g.LongCacheWrite1h != 3e6 {
		t.Fatal(g)
	}
	if h, _ := tab.Lookup("claude-haiku-5-5"); h.LongAbove != 0 || h.Input != 200_000 {
		t.Fatal("a file entry replaces the built-in entry whole", h)
	}
	for _, bad := range []string{`{"models":{"x":{"input":1,"output":1,"long_input":2}}}`,
		`{"models":{"x":{"input":1,"output":1,"long_above":0,"long_input":2,"long_output":2}}}`,
		`{"models":{"x":{"input":1,"output":1,"long_above":10}}}`,
		`{"models":{"x":{"input":1,"output":1,"long_above":"1.5","long_input":2,"long_output":2}}}`} {
		if _, err := ParsePrices([]byte(bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}
