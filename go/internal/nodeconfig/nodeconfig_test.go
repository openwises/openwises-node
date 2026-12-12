package nodeconfig

import (
	"database/sql"
	"encoding/json"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"

	_ "github.com/mattn/go-sqlite3"
)

const testNow = int64(1_900_000_000)

func testService(t *testing.T) *Service {
	t.Helper()
	db, err := sql.Open("sqlite3", "file:"+t.Name()+"?mode=memory&cache=shared")
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { db.Close() })
	for _, q := range []string{
		`CREATE TABLE license_authority_bindings(instance_id TEXT PRIMARY KEY,owner_id TEXT,order_id TEXT,license_id TEXT,revision INTEGER,entitlement_end INTEGER,status TEXT)`,
		`CREATE TABLE instance_connector_delivery(instance_id TEXT PRIMARY KEY,owner_id TEXT,device_id TEXT,hostname TEXT,tunnel_id TEXT,envelope TEXT,usable INTEGER,updated_at INTEGER)`,
		`CREATE TABLE instance_public_offers(instance_id TEXT PRIMARY KEY,owner_id TEXT,device_id TEXT,offers TEXT,offer_count INTEGER,reported_at INTEGER)`,
		`INSERT INTO license_authority_bindings VALUES('inst-a','owner','o','l',1,1900086400,'active')`,
		`INSERT INTO license_authority_bindings VALUES('inst-b','other','o','l',1,1900086400,'active')`,
		`INSERT INTO license_authority_bindings VALUES('inst-x','owner','o','l',1,1800000000,'active')`,
		`INSERT INTO instance_connector_delivery VALUES('inst-a','owner','d','nabc.openwises.com','t','{}',1,1)`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	s := &Service{DB: db, Now: func() int64 { return testNow }, Origin: "https://openwises.com"}
	if err := s.Initialize(); err != nil {
		t.Fatal(err)
	}
	// -18: the fixture nodes have a city (the sale gate needs one).
	if _, err := db.Exec(`INSERT INTO node_locations(instance_id,city_id,actor,updated) VALUES('inst-a','vn-hanoi','t',1),('inst-b','vn-hanoi','t',1),('inst-x','vn-hanoi','t',1)`); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestOwnsOnlyActiveOwner(t *testing.T) {
	s := testService(t)
	for _, c := range []struct {
		owner, iid string
		want       bool
	}{{"owner", "inst-a", true}, {"owner", "inst-b", false}, {"owner", "inst-x", false}, {"", "inst-a", false}, {"owner", "nope", false}} {
		if got, err := s.Owns(c.owner, c.iid); err != nil || got != c.want {
			t.Fatalf("Owns(%s,%s)=%v,%v", c.owner, c.iid, got, err)
		}
	}
	if _, err := s.Load("owner", "inst-b"); err != ErrNotOwner {
		t.Fatalf("other owner's node: %v", err)
	}
}

func TestSeedFromReportedOffersOnce(t *testing.T) {
	s := testService(t)
	offers := `[{"id":2,"plan_id":7,"name":"1 Seat","name_zh":"1席位","name_en":"1 Seat","ai_category":"Claude · Codex","seats":1,"price_minor":2250,"currency":"USD","period":"month","enabled":true},
{"id":3,"plan_id":8,"name":"","name_zh":"三席位","name_en":"","ai_category":"","seats":3,"price_minor":5000,"currency":"EUR","period":"year","enabled":true},
{"id":4,"plan_id":9,"name":"bad","name_zh":"","name_en":"","ai_category":"","seats":1,"price_minor":100,"currency":"JPY","period":"month","enabled":true}]`
	if _, err := s.DB.Exec(`INSERT INTO instance_public_offers VALUES('inst-a','owner','d',?,3,1)`, offers); err != nil {
		t.Fatal(err)
	}
	st, err := s.Load("owner", "inst-a")
	if err != nil {
		t.Fatal(err)
	}
	if len(st.Plans) != 2 || st.Plans[0].PlanID != 7 || st.Plans[0].Name != "1 Seat" || st.Plans[1].Name != "三席位" || st.Plans[1].Currency != "EUR" {
		t.Fatalf("seeded plans: %+v", st.Plans)
	}
	if st.Rev != 2 || st.AppliedRev != 0 || st.Synced() || st.SSO {
		t.Fatalf("state after seed: %+v", st)
	}
	// Withdrawing every plan never re-imports.
	for _, p := range st.Plans {
		if err := s.SetEnabled("owner", "inst-a", p.Ref, false); err != nil {
			t.Fatal(err)
		}
	}
	st, _ = s.Load("owner", "inst-a")
	if len(st.Plans) != 2 || st.Plans[0].Enabled || st.Rev != 4 {
		t.Fatalf("after withdraw: %+v", st)
	}
}

func TestSavePlanValidation(t *testing.T) {
	s := testService(t)
	good := Plan{Name: " Claude 标准版 ", AICategory: "Claude", Seats: 1, PriceMinor: 2000, Currency: "usd", Period: "month", Enabled: true}
	if err := s.SavePlan("owner", "inst-a", good); err != nil {
		t.Fatal(err)
	}
	st, _ := s.Load("owner", "inst-a")
	if len(st.Plans) != 1 || st.Plans[0].Name != "Claude 标准版" || st.Plans[0].Currency != "USD" || !ValidPlanRef(st.Plans[0].Ref) {
		t.Fatalf("saved: %+v", st.Plans)
	}
	for _, c := range []struct {
		p    Plan
		want error
	}{
		{Plan{Name: "", Seats: 1, PriceMinor: 1, Currency: "USD", Period: "month"}, ErrName},
		{Plan{Name: strings.Repeat("长", 61), Seats: 1, PriceMinor: 1, Currency: "USD", Period: "month"}, ErrName},
		{Plan{Name: "x", AICategory: strings.Repeat("c", 41), Seats: 1, PriceMinor: 1, Currency: "USD", Period: "month"}, ErrCategory},
		{Plan{Name: "x", Seats: 0, PriceMinor: 1, Currency: "USD", Period: "month"}, ErrSeats},
		{Plan{Name: "x", Seats: 101, PriceMinor: 1, Currency: "USD", Period: "month"}, ErrSeats},
		{Plan{Name: "x", Seats: 1, PriceMinor: 0, Currency: "USD", Period: "month", Enabled: true}, ErrPrice},
		{Plan{Name: "x", Seats: 1, PriceMinor: -1, Currency: "USD", Period: "month"}, ErrPrice},
		{Plan{Name: "x", Seats: 1, PriceMinor: 1, Currency: "JPY", Period: "month"}, ErrCurrency},
		{Plan{Name: "x", Seats: 1, PriceMinor: 1, Currency: "USD", Period: "week"}, ErrPeriod},
		{Plan{Name: "claude 标准版", Seats: 1, PriceMinor: 1, Currency: "USD", Period: "month"}, ErrNameTaken},
		{Plan{Ref: "np_0000000000000000", Name: "y", Seats: 1, PriceMinor: 1, Currency: "USD", Period: "month"}, ErrNoPlan},
	} {
		if err := s.SavePlan("owner", "inst-a", c.p); err != c.want {
			t.Fatalf("%+v: got %v want %v", c.p, err, c.want)
		}
	}
	if err := s.SavePlan("other", "inst-a", good); err != ErrNotOwner {
		t.Fatalf("not owner: %v", err)
	}
	// Edit keeps the ref and may keep its own name.
	p := st.Plans[0]
	p.PriceMinor, p.Period = 9900, "half_year"
	if err := s.SavePlan("owner", "inst-a", p); err != nil {
		t.Fatal(err)
	}
	st, _ = s.Load("owner", "inst-a")
	if st.Plans[0].Ref != p.Ref || st.Plans[0].PriceMinor != 9900 || st.Plans[0].Period != "half_year" {
		t.Fatalf("edit: %+v", st.Plans[0])
	}
}

func TestParsePriceAndFormat(t *testing.T) {
	for in, want := range map[string]int64{"20": 2000, "19.9": 1990, "0.01": 1, "100000": 10_000_000} {
		if got, ok := ParsePrice(in); !ok || got != want {
			t.Fatalf("ParsePrice(%q)=%d,%v", in, got, ok)
		}
	}
	for _, bad := range []string{"", "0", "-1", "1.001", "1e3", "100000.01", "abc"} {
		if _, ok := ParsePrice(bad); ok {
			t.Fatalf("ParsePrice(%q) accepted", bad)
		}
	}
	if FormatAmount(2000) != "20" || FormatAmount(1990) != "19.90" || FormatAmount(5) != "0.05" {
		t.Fatal("FormatAmount")
	}
}

func TestRatesFileOfficialPercentAndOverride(t *testing.T) {
	off := BuiltinRates()
	f := (&OwnerRates{}).File(off)
	models := f["models"].(map[string]any)
	if len(models) != len(off.Models) {
		t.Fatalf("official file models: %d", len(models))
	}
	if got := models["claude-sonnet-4-5"].(map[string]any); got["input"] != "3" || got["output"] != "15" || got["cache_read"] != "0.3" ||
		got["cache_write_5m"] != "3.75" || got["cache_write_1h"] != "6" {
		t.Fatalf("sonnet official: %v", got)
	}
	r := &OwnerRates{Percent: 120}
	if got := r.File(off)["models"].(map[string]any)["claude-sonnet-4-5"].(map[string]any); got["input"] != "3.6" || got["output"] != "18" {
		t.Fatalf("120%%: %v", got)
	}
	m, _ := off.Find("claude-opus-4-5")
	x, differs, err := OverrideFromForm(m, 120, "4", "", "", "")
	if err != nil || !differs || x.Input != 4_000_000 || x.Output != 30_000_000 {
		t.Fatalf("override: %+v %v %v", x, differs, err)
	}
	if _, differs, _ := OverrideFromForm(m, 120, "", "", "", ""); differs {
		t.Fatal("empty form is an override")
	}
	x, _, _ = OverrideFromForm(m, 100, "", "", "", "10")
	if x.CacheWrite5m != 10_000_000 || x.CacheWrite1h != 16_000_000 {
		t.Fatalf("cache write ratio: %+v", x)
	}
	if _, _, err := OverrideFromForm(m, 100, "-1", "", "", ""); err != ErrRate {
		t.Fatalf("negative rate: %v", err)
	}
	r.Models = map[string]Rate{"claude-opus-4-5": x}
	if r.Summary("zh") != "按官方价的 120% 计费；1 个模型单独定价" || r.Summary("en") != "Billed at 120% of official prices; 1 model has its own rates" {
		t.Fatalf("summary: %q / %q", r.Summary("zh"), r.Summary("en"))
	}
	if (&OwnerRates{}).Summary("zh") != "按官方价计费" {
		t.Fatal("official summary")
	}
	// The file is a valid MODPROXY_PRICES document: decimal strings only,
	// known keys only.
	raw, _ := json.Marshal(r.File(off))
	if regexp.MustCompile(`"[0-9.]+[eE]`).Match(raw) {
		t.Fatalf("exponent in file: %s", raw)
	}
}

func TestParseOfficialExtendsBuiltin(t *testing.T) {
	tbl, err := ParseOfficial([]byte(`{"models":{"gpt-6.1-sol":{"input":"1.25","output":"10","cache_read":"0.125"},"claude-haiku-4-5":{"input":"1","output":"5"}},"prefixes":{"deepseek-":{"input":"0.27","output":"1.1"}}}`))
	if err != nil {
		t.Fatal(err)
	}
	g, ok := tbl.Find("gpt-6.1-sol")
	if !ok || !g.HasRead || g.HasWrite || g.Rate.CacheRead != 125_000 {
		t.Fatalf("gpt: %+v", g)
	}
	h, _ := tbl.Find("claude-haiku-4-5")
	if h.HasRead || h.HasWrite {
		t.Fatalf("haiku replaced: %+v", h)
	}
	f := (&OwnerRates{}).File(tbl)
	if p := f["prefixes"].(map[string]any)["deepseek-"].(map[string]any); p["input"] != "0.27" {
		t.Fatalf("prefix: %v", p)
	}
	if _, err := ParseOfficial([]byte(`{"models":{"x":{"input":"1"}}}`)); err == nil {
		t.Fatal("missing output accepted")
	}
	if _, err := ParseOfficial([]byte(`{"models":{"x":{"input":"1","output":"1","bogus":"1"}}}`)); err == nil {
		t.Fatal("unknown field accepted")
	}
}

func TestSaveRatesBumpsRevAndValidates(t *testing.T) {
	s := testService(t)
	st, _ := s.Load("owner", "inst-a")
	rev := st.Rev
	if err := s.SaveRates("owner", "inst-a", &OwnerRates{Percent: 5}); err != ErrPercent {
		t.Fatalf("5%%: %v", err)
	}
	if err := s.SaveRates("owner", "inst-a", &OwnerRates{Percent: 150}); err != nil {
		t.Fatal(err)
	}
	st, _ = s.Load("owner", "inst-a")
	if st.Rev != rev+1 || st.Rates.Pct() != 150 {
		t.Fatalf("rates: %+v", st)
	}
	if err := s.SaveRates("owner", "inst-a", nil); err != nil {
		t.Fatal(err)
	}
	st, _ = s.Load("owner", "inst-a")
	if !st.Rates.Official() {
		t.Fatal("reset")
	}
}

func TestAdminSSOOwnerHostAndSignature(t *testing.T) {
	s := testService(t)
	state := strings.Repeat("a1", 16)
	if _, err := s.Load("owner", "inst-a"); err != nil {
		t.Fatal(err)
	}
	// The node has not taken the key yet.
	if _, err := s.AdminSSO("owner", "inst-a", "nabc.openwises.com", state); err != ErrNoHost {
		t.Fatalf("before apply: %v", err)
	}
	if ok, _ := s.AdminReady("inst-a"); ok {
		t.Fatal("ready before apply")
	}
	if _, err := s.DB.Exec(`UPDATE node_config SET applied_rev=rev WHERE instance_id='inst-a'`); err != nil {
		t.Fatal(err)
	}
	if ok, _ := s.AdminReady("inst-a"); !ok {
		t.Fatal("not ready after apply")
	}
	if _, err := s.AdminSSO("other", "inst-a", "nabc.openwises.com", state); err != ErrNotOwner {
		t.Fatalf("other owner: %v", err)
	}
	if _, err := s.AdminSSO("owner", "inst-a", "evil.example.com", state); err != ErrState {
		t.Fatalf("foreign host: %v", err)
	}
	if _, err := s.AdminSSO("owner", "inst-a", "nabc.openwises.com", "short"); err != ErrState {
		t.Fatalf("bad state: %v", err)
	}
	target, err := s.AdminSSO("owner", "inst-a", "NABC.openwises.com", state)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(target)
	q := u.Query()
	if u.Scheme != "https" || u.Host != "nabc.openwises.com" || u.Path != NodeSSOPath || q.Get("iid") != "inst-a" || q.Get("state") != state {
		t.Fatalf("target: %s", target)
	}
	exp, _ := strconv.ParseInt(q.Get("exp"), 10, 64)
	if exp != testNow+AssertionTTL {
		t.Fatalf("exp: %d", exp)
	}
	var secret string
	_ = s.DB.QueryRow(`SELECT sso_secret FROM node_config WHERE instance_id='inst-a'`).Scan(&secret)
	if len(secret) != 64 || q.Get("sig") != SSOSig(secret, "inst-a", "nabc.openwises.com", state, exp, q.Get("n")) {
		t.Fatal("signature")
	}
	// Node custom domains were cancelled: a node_custom_domains row
	// (left from an earlier build) is never a sign-in return host.
	if _, err := s.DB.Exec(`CREATE TABLE node_custom_domains(instance_id TEXT PRIMARY KEY,hostname TEXT,status TEXT)`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB.Exec(`INSERT INTO node_custom_domains VALUES('inst-a','ai.example.com','active')`); err != nil {
		t.Fatal(err)
	}
	if h, _ := s.NodeHost("inst-a"); h != "nabc.openwises.com" {
		t.Fatalf("host: %s", h)
	}
	if _, err := s.AdminSSO("owner", "inst-a", "ai.example.com", state); err == nil {
		t.Fatal("custom domain accepted")
	}
}

func TestParseRequest(t *testing.T) {
	ok := map[string]any{"schema_version": int64(1), "instance_id": "inst-a", "applied_rev": int64(3)}
	if r, err := Parse(ok); err != nil || r.AppliedRev != 3 {
		t.Fatalf("parse: %v %v", r, err)
	}
	for _, bad := range []map[string]any{
		{"schema_version": int64(2), "instance_id": "inst-a", "applied_rev": int64(0)},
		{"schema_version": int64(1), "instance_id": "", "applied_rev": int64(0)},
		{"schema_version": int64(1), "instance_id": "inst-a", "applied_rev": int64(-1)},
		{"schema_version": int64(1), "instance_id": "inst-a"},
		{"schema_version": int64(1), "instance_id": "inst-a", "applied_rev": int64(0), "x": 1},
	} {
		if _, err := Parse(bad); err == nil {
			t.Fatalf("accepted %v", bad)
		}
	}
}

// The built-in official table carries the Codex / OpenAI models and the
// long-context tiers (same values as the instance metering built-ins), so
// OPENWISES_OFFICIAL_PRICES is optional; the node file keeps each tier.
func TestBuiltinRatesCodexAndLongTiers(t *testing.T) {
	off := BuiltinRates()
	models := (&OwnerRates{}).File(off)["models"].(map[string]any)
	sol := models["gpt-6.1-sol"].(map[string]any)
	want := map[string]any{"input": "2", "output": "10", "cache_read": "0.1",
		"long_above": "272000", "long_input": "4", "long_output": "15", "long_cache_read": "0.2"}
	if len(sol) != len(want) {
		t.Fatalf("gpt-6.1-sol: %v", sol)
	}
	for k, v := range want {
		if sol[k] != v {
			t.Fatalf("gpt-6.1-sol %s: %v", k, sol[k])
		}
	}
	for _, name := range []string{"gpt-6-astra", "gpt-6.1-terra", "gpt-6-sol", "gpt-6-luna", "gpt-5.6-sol", "gpt-5.6-terra", "gpt-5.6-luna", "claude-fable-5-2"} {
		if _, ok := models[name]; !ok {
			t.Fatalf("%s missing", name)
		}
	}
	h := models["claude-haiku-5-5"].(map[string]any)
	if h["long_above"] != "100000" || h["long_input"] != "0.5" || h["long_output"] != "2.5" ||
		h["long_cache_read"] != "0.05" || h["long_cache_write_5m"] != "0.625" || h["long_cache_write_1h"] != "1" {
		t.Fatalf("haiku 5.5 tier: %v", h)
	}
	if _, ok := models["claude-opus-4-5"].(map[string]any)["long_above"]; ok {
		t.Fatal("tier on a flat model")
	}
	// 120% scales the tier; the document parses back as an official file.
	r := &OwnerRates{Percent: 120}
	if got := r.File(off)["models"].(map[string]any)["gpt-6.1-sol"].(map[string]any); got["long_input"] != "4.8" || got["long_output"] != "18" {
		t.Fatalf("120%% tier: %v", got)
	}
	raw, _ := json.Marshal(r.File(off))
	back, err := ParseOfficial(raw)
	if err != nil {
		t.Fatal(err)
	}
	if m, _ := back.Find("gpt-6.1-sol"); m.Rate.LongAbove != 272_000 || m.Rate.LongInput != 4_800_000 {
		t.Fatalf("round trip: %+v", m.Rate)
	}
	// An owner override keeps the tier in the official proportion.
	m, _ := off.Find("gpt-6.1-sol")
	x, differs, err := OverrideFromForm(m, 100, "3", "", "", "")
	if err != nil || !differs || x.LongAbove != 272_000 || x.LongInput != 6_000_000 || x.LongOutput != 15_000_000 {
		t.Fatalf("override tier: %+v %v %v", x, differs, err)
	}
	if _, differs, _ := OverrideFromForm(m, 100, "", "", "", ""); differs {
		t.Fatal("empty form is an override (tier)")
	}
	if _, err := ParseOfficial([]byte(`{"models":{"x":{"input":"1","output":"1","long_input":"2"}}}`)); err == nil {
		t.Fatal("long_input without long_above accepted")
	}
}

func TestParseIDEHosts(t *testing.T) {
	a, b := "ide-"+strings.Repeat("a", 24), "ide-"+strings.Repeat("b", 24)
	base := func() map[string]any {
		return map[string]any{"schema_version": int64(1), "instance_id": "inst-a", "applied_rev": int64(3)}
	}
	r, err := Parse(base())
	if err != nil || r.IDEHosts != nil {
		t.Fatalf("absent: %v %v", r, err)
	}
	body := base()
	body["ide_hosts"] = []any{b, a}
	if r, err := Parse(body); err != nil || strings.Join(r.IDEHosts, ",") != a+","+b {
		t.Fatalf("valid: %v %v", r, err)
	}
	body["ide_hosts"] = []any{}
	if r, err := Parse(body); err != nil || r.IDEHosts == nil || len(r.IDEHosts) != 0 {
		t.Fatalf("empty: %v %v", r, err)
	}
	many := []any{}
	for i := 0; i <= MaxIDEHosts; i++ {
		many = append(many, "ide-"+strconv.FormatInt(int64(1e15)+int64(i), 16)+"00000000000")
	}
	for _, bad := range []any{[]any{a, a}, []any{"ide-x"}, []any{1}, "ide", many, []any{a + ".openwises.com"}} {
		body["ide_hosts"] = bad
		r, err := Parse(body)
		if err != nil || r.IDEHosts != nil {
			t.Fatalf("malformed %v must be dropped: %v %v", bad, r, err)
		}
	}
	body["usage"] = []any{}
	body["ide_hosts"] = []any{a}
	if r, err := Parse(body); err != nil || len(r.IDEHosts) != 1 {
		t.Fatalf("with usage: %v %v", r, err)
	}
	body["x"] = 1
	if _, err := Parse(body); err == nil {
		t.Fatal("unknown key accepted")
	}
}

// Agent 1.0.15 sends "tz" with its node-config report; old agents never
// do and an invalid zone is dropped, never refused.
func TestParseTimezone(t *testing.T) {
	base := func() map[string]any {
		return map[string]any{"schema_version": int64(1), "instance_id": "0b1c2d3e-4f50-4617-8899-aabbccddeeff", "applied_rev": int64(0)}
	}
	b := base()
	b["tz"] = "Asia/Ho_Chi_Minh"
	req, err := Parse(b)
	if err != nil || req.TZ != "Asia/Ho_Chi_Minh" {
		t.Fatalf("tz: %+v %v", req, err)
	}
	b = base()
	b["tz"] = "no such/zone/x/y"
	if req, err := Parse(b); err != nil || req.TZ != "" {
		t.Fatalf("invalid tz: %+v %v", req, err)
	}
	if req, err := Parse(base()); err != nil || req.TZ != "" {
		t.Fatalf("no tz: %+v %v", req, err)
	}
}
