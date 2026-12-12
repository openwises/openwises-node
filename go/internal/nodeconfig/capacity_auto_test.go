package nodeconfig

import (
	"database/sql"
	"fmt"
	"strings"
	"testing"

	"openwises/platform/internal/identity"
)

func TestAutoMath(t *testing.T) {
	if AutoEstimate(260_000_000, 20) != 1_300_000_000 || AutoEstimate(1, 9) != 0 || AutoEstimate(0, 50) != 0 || AutoEstimate(-1, 50) != 0 {
		t.Fatal("estimate")
	}
	if AutoSmooth(0, 5) != 5 || AutoSmooth(1300, 1000) != 1210 {
		t.Fatal("smooth")
	}
	if AutoClamp(0, 300) != 300 || AutoClamp(100, 300) != 300 || AutoClamp(5000, 300) != 3000 || AutoClamp(900, 300) != 900 {
		t.Fatal("clamp")
	}
	if v, l := AutoStep(0, 50, 0); v != 50 || l != 0 {
		t.Fatal("first")
	}
	if v, l := AutoStep(100, 85, 0); v != 85 || l != 0 {
		t.Fatal("small drop applies")
	}
	if v, l := AutoStep(100, 50, 0); v != 100 || l != 1 {
		t.Fatal("big drop holds")
	}
	if v, l := AutoStep(100, 50, 2); v != 50 || l != 0 {
		t.Fatal("third big drop applies")
	}
	if v, l := AutoStep(100, 150, 2); v != 150 || l != 0 {
		t.Fatal("rise resets")
	}
}

func TestCapacityAutoExchange(t *testing.T) {
	path := t.TempDir() + "/auto.db"
	factory := func() (*sql.DB, error) { return sql.Open("sqlite", "file:"+path+"?_pragma=busy_timeout(10000)") }
	db, err := factory()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	table := BuiltinRates()
	s := &Service{DB: db, Now: func() int64 { return testNow }, Origin: "https://openwises.com", Official: func() *RateTable { return table }}
	if err := s.Initialize(); err != nil {
		t.Fatal(err)
	}
	if err := Migrate(db); err != nil {
		t.Fatal(err)
	}
	store, err := identity.NewStore(identity.StoreConfig{DB: factory, Now: func() int64 { return testNow },
		LoadAccount: func(c *identity.Conn, uid any) (*identity.Account, error) { return nil, nil },
		Audit:       func(c *identity.Conn, kind, device string, userID any) error { return nil },
		Origin:      "https://openwises.com", SiteID: "a2fdd6c4-455f-4bb4-8c50-e4e6cee2adc5", RateKey: []byte("synthetic-rate-key-only-32-bytes!!"), Profile: identity.InstanceProfile})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO node_plans(ref,instance_id,plan_id,name,ai_category,seats,price_minor,currency,period,enabled,position,limits,max_seats_total,created,updated)
 VALUES('np_00000000000000e1','inst-auto',0,'Pct Plan','Claude',1,1000,'USD','month',1,0,'',0,1,1)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO node_plan_pct(instance_id,ref,family,h5,week,updated) VALUES('inst-auto','np_00000000000000e1','claude',0,300,1)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO node_release(instance_id,version,updated) VALUES('inst-auto',?,1)`, LimitsPctNodeVersion); err != nil {
		t.Fatal(err)
	}
	both := []string{CapUpstreamState, CapUpstreamSpend}
	report := func(caps []string, week, spendWeek int64) map[string]any {
		t.Helper()
		var out map[string]any
		up := []UpstreamAccount{{Ref: "aaaaaaaaaaaa", Family: "claude", Tier: "max_5x", Status: "ok", H5Used: -1, WeekUsed: week, SpendH5: -1, SpendWeek: spendWeek}}
		if err := store.WithConn(func(c *identity.Conn) error {
			var e error
			out, e = s.Exchange(c, &Request{InstanceID: "inst-auto", AppliedRev: 0, Caps: caps, Upstream: up}, testNow)
			return e
		}); err != nil {
			t.Fatal(err)
		}
		return out
	}
	week := func() int64 { return s.FamilyCapacity("inst-auto")["claude"].Week }
	accepted := func(out map[string]any, c string) bool {
		return strings.Contains(" "+strings.Trim(fmt.Sprint(out["accepts"]), "[]")+" ", " "+c+" ")
	}

	// An older node (no spend cap): tier table only, cap not accepted.
	if out := report([]string{CapUpstreamState}, 20, -1); accepted(out, CapUpstreamSpend) || week() != 300_000_000 {
		t.Fatalf("old node: week %d accepts %v", week(), out["accepts"])
	}
	// Below 10% used: no estimate.
	if out := report(both, 5, 65_000_000); !accepted(out, CapUpstreamSpend) || week() != 300_000_000 {
		t.Fatalf("low used: %d %v", week(), out["accepts"])
	}
	// 20% used for USD 260: USD 1300/week measured.
	report(both, 20, 260_000_000)
	if week() != 1_300_000_000 {
		t.Fatalf("measured %d", week())
	}
	if src := s.CapacitySources("inst-auto")["claude"]; src.Source != "measured" || src.Factor != 4.3 {
		t.Fatalf("source %+v", src)
	}
	// The node gets dollars from it: 30% of 1300 = 390.
	out := report(both, 20, 999_000_000) // same used %: no new information, unchanged
	if week() != 1_300_000_000 {
		t.Fatalf("unchanged used moved it: %d", week())
	}
	_ = out
	if err := store.WithConn(func(c *identity.Conn) error {
		_, e := c.Exec(`UPDATE node_config SET rev=rev+1 WHERE instance_id='inst-auto'`)
		return e
	}); err != nil {
		t.Fatal(err)
	}
	out = report(both, 20, 260_000_000)
	p := out["config"].(map[string]any)["plans"].([]any)[0].(map[string]any)
	if lp, _ := p["limits_pct"].(map[string]map[string]float64); len(lp) != 0 {
		t.Fatalf("measured AI still sends limits_pct: %v", p)
	}
	if lim := p["limits"].(map[string]any)["claude"].(map[string]any); lim["week"] != Dollars(390_000_000) {
		t.Fatalf("limits %v", lim)
	}
	// EMA: 40% for USD 400 -> estimate 1000 -> 0.7*1300+0.3*1000 = 1210.
	report(both, 40, 400_000_000)
	if week() != 1_210_000_000 {
		t.Fatalf("ema %d", week())
	}
	// A big drop waits for 3 reports in a row.
	report(both, 50, 100_000_000) // ema 907
	if week() != 1_210_000_000 {
		t.Fatalf("drop 1 applied %d", week())
	}
	report(both, 60, 120_000_000) // ema 695
	if week() != 1_210_000_000 {
		t.Fatalf("drop 2 applied %d", week())
	}
	report(both, 70, 140_000_000) // ema 547 -> applies
	if w := week(); w < 540_000_000 || w > 550_000_000 {
		t.Fatalf("drop 3 not applied %d", w)
	}
	// Never above 10x the table.
	if _, err := db.Exec(`DELETE FROM node_capacity_est`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`DELETE FROM node_capacity_auto`); err != nil {
		t.Fatal(err)
	}
	report(both, 10, 900_000_000)
	if week() != 3_000_000_000 {
		t.Fatalf("cap %d", week())
	}
	// A pin wins.
	if _, err := db.Exec(`INSERT OR REPLACE INTO node_capacity_pin(instance_id,family,h5,week,actor,at) VALUES('inst-auto','claude',0,1500000000,'t',1)`); err != nil {
		t.Fatal(err)
	}
	if week() != 1_500_000_000 || s.CapacitySources("inst-auto")["claude"].Source != "pin" {
		t.Fatalf("pin %d", week())
	}
	if _, err := db.Exec(`DELETE FROM node_capacity_pin`); err != nil {
		t.Fatal(err)
	}
	// Sign-out drops the estimate: back to the table... signed-out counts 0.
	var out2 map[string]any
	if err := store.WithConn(func(c *identity.Conn) error {
		var e error
		out2, e = s.Exchange(c, &Request{InstanceID: "inst-auto", Caps: both, Upstream: []UpstreamAccount{{Ref: "aaaaaaaaaaaa", Family: "claude", Tier: "max_5x", Status: "needs_login", H5Used: -1, WeekUsed: -1, SpendH5: -1, SpendWeek: -1}}}, testNow)
		return e
	}); err != nil {
		t.Fatal(err)
	}
	_ = out2
	var n int
	if err := db.QueryRow(`SELECT count(*) FROM node_capacity_est`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("estimate kept after sign-out: %d %v", n, err)
	}
	if err := db.QueryRow(`SELECT count(*) FROM node_capacity_auto`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("auto kept after sign-out: %d %v", n, err)
	}
}

func TestParseUpstreamSpend(t *testing.T) {
	row := func() map[string]any {
		return map[string]any{"ref": "aaaaaaaaaaaa", "family": "claude", "tier": "max_5x", "status": "ok", "until": float64(0),
			"h5_used": float64(10), "week_used": nil, "week_reset": float64(0), "changed_at": float64(0)}
	}
	if _, ok := parseUpstream([]any{row()}, false); !ok {
		t.Fatal("plain")
	}
	r := row()
	r["spend_h5"], r["spend_week"] = float64(12345), nil
	if _, ok := parseUpstream([]any{r}, false); ok {
		t.Fatal("spend keys without the cap accepted")
	}
	up, ok := parseUpstream([]any{r}, true)
	if !ok || up[0].SpendH5 != 12345 || up[0].SpendWeek != -1 {
		t.Fatalf("spend %+v %v", up, ok)
	}
	if _, ok := parseUpstream([]any{row()}, true); ok {
		t.Fatal("cap declared but keys missing accepted")
	}
	r["spend_h5"] = float64(-1)
	if _, ok := parseUpstream([]any{r}, true); ok {
		t.Fatal("negative spend")
	}
}
