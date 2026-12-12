package familylimits

import (
	"strings"
	"testing"

	"openwises/platform/internal/upstreamseats"
)

func TestFamilyOf(t *testing.T) {
	for m, want := range map[string]string{
		"claude-opus-5-5": Claude, "anthropic/claude-sonnet-4-5": Claude, "anthropic.claude-haiku-4-5": Claude,
		"gpt-6.1-sol": Codex, "openai/whatever": Codex, "gpt-5-codex": Codex, "codex-mini": Codex, "o3": Codex, "o4-mini": Codex,
		"gemini-3-pro": "", "deepseek-chat": "", "omni": "", "": "",
	} {
		if got := FamilyOf(m); got != want {
			t.Errorf("FamilyOf(%q)=%q want %q", m, got, want)
		}
	}
}

func TestPlanFamilies(t *testing.T) {
	for models, want := range map[string]string{
		"": "claude,codex", "*": "claude,codex", "claude-*": "claude", "claude-opus-5-5 claude-sonnet-5": "claude",
		"gpt-*": "codex", "openai/*,claude*": "claude,codex", "gemini-*": "",
	} {
		if got := strings.Join(PlanFamilies(models), ","); got != want {
			t.Errorf("PlanFamilies(%q)=%q want %q", models, got, want)
		}
	}
}

func TestCapacityAndCompute(t *testing.T) {
	rep := upstreamseats.Report{Accounts: []upstreamseats.Counted{
		{Account: upstreamseats.Account{Agent: "claude"}, Tier: "claude-max-20x", Source: upstreamseats.SourceDetected},
		{Account: upstreamseats.Account{Agent: "claude"}, Tier: "claude-pro", Source: upstreamseats.SourceDeclared},
		{Account: upstreamseats.Account{Agent: "claude"}, Tier: "claude-max-5x", Source: upstreamseats.SourceLapsed},
		{Account: upstreamseats.Account{Agent: "codex"}, Tier: "codex-pro", Source: upstreamseats.SourceDetected},
	}}
	table := CapacityTable(`{"codex-pro":{"h5":"40"}}`)
	capa := Capacity(rep, table)
	// 30 days = week × 30/7 per tier (owner 2026-11-13)
	if capa[Claude] != (Allowance{H5: 84_000_000, Week: 1_260_000_000, D30: 5_399_999_999}) || capa[Codex] != (Allowance{H5: 40_000_000, Week: 400_000_000, D30: 1_714_285_714}) {
		t.Fatalf("capacity: %+v", capa)
	}
	plans := []Plan{
		{ID: 1, Models: "claude-*", Users: 3},
		{ID: 2, Models: "", Users: 1, Overrides: map[string]map[string]int64{Codex: {Week: 7_500_000}}},
		{ID: 3, Models: "gemini-*", Users: 5},
	}
	got := Compute(plans, capa)
	// Claude sold to 4 users (plan 1: 3, plan 2: 1); Codex to 1.
	if got[1][Claude] != (Allowance{H5: 21_000_000, Week: 315_000_000, D30: 1_349_999_999}) {
		t.Fatalf("plan 1: %+v", got[1])
	}
	if _, ok := got[1][Codex]; ok {
		t.Fatal("plan 1 has no Codex")
	}
	if got[2][Codex] != (Allowance{H5: 40_000_000, Week: 7_500_000, D30: 1_714_285_714}) || got[2][Claude].H5 != 21_000_000 {
		t.Fatalf("plan 2: %+v", got[2])
	}
	if _, ok := got[3]; ok {
		t.Fatal("gemini plan has no family limit")
	}
	// No capacity and no override: no family limit.
	if c := Compute([]Plan{{ID: 9, Models: "claude-*", Users: 2}}, nil); len(c) != 0 {
		t.Fatalf("no capacity: %+v", c)
	}
}

func TestFileRoundTripAndValidation(t *testing.T) {
	c := map[int64]map[string]Allowance{7: {Claude: {H5: 2_500_000, Week: 50_000_000, D30: 200_000_000}}, 3: {Codex: {Week: 1}}}
	b := Encode(c)
	if string(b) != `{"schema_version":1,"plans":{"3":{"codex":{"week":"0.000001"}},"7":{"claude":{"d30":"200","h5":"2.5","week":"50"}}}}`+"\n" {
		t.Fatalf("encode: %s", b)
	}
	back, err := Parse(b)
	if err != nil || back[7][Claude] != c[7][Claude] || back[3][Codex] != c[3][Codex] {
		t.Fatalf("parse: %+v %v", back, err)
	}
	for _, bad := range []string{`{"schema_version":2,"plans":{}}`, `{"schema_version":1,"plans":{"x":{}}}`,
		`{"schema_version":1,"plans":{"1":{"gemini":{}}}}`, `{"schema_version":1,"plans":{"1":{"claude":{"day":"1"}}}}`,
		`{"schema_version":1,"plans":{"1":{"claude":{"h5":"-1"}}}}`, `{"schema_version":1,"plans":{},"x":1}`} {
		if _, err := Parse([]byte(bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	if _, err := ParseSet(`{"claude":{"h5":"abc"}}`); err == nil {
		t.Fatal("bad override accepted")
	}
}

// Owner rule 2026-11-12: a plan with a seat cap gets capacity ÷ cap per
// seat, whoever else uses the node (the owner's own users included).
func TestComputeSeatCap(t *testing.T) {
	capa := map[string]Allowance{"claude": {H5: 300, Week: 3000}}
	out := Compute([]Plan{{ID: 5, Models: "claude/*", Users: 0, SeatCap: 3}, {ID: 4, Models: "claude/*", Users: 2}}, capa)
	if out[5]["claude"].H5 != 100 || out[5]["claude"].Week != 1000 {
		t.Fatalf("capped plan: %+v", out[5])
	}
	if out[4]["claude"].H5 != 150 {
		t.Fatalf("other plan: %+v", out[4])
	}
}

// A 30-day override from the main site replaces the derived amount.
func TestComputeD30Override(t *testing.T) {
	capa := map[string]Allowance{"claude": {H5: 300, Week: 3000, D30: 12000}}
	out := Compute([]Plan{{ID: 1, Models: "claude/*", Users: 1, Overrides: map[string]map[string]int64{Claude: {D30: 500}}}}, capa)
	if out[1][Claude] != (Allowance{H5: 300, Week: 3000, D30: 500}) {
		t.Fatalf("override: %+v", out[1])
	}
	if set, err := ParseSet(`{"claude":{"d30":"5"}}`); err != nil || set[Claude][D30] != 5_000_000 {
		t.Fatalf("parse d30: %v %v", set, err)
	}
}
