package codexmodels

import (
	"encoding/json"
	"strings"
	"testing"
)

const now = int64(1_800_000_000)

// The exact upstream answers seen on Hanoi 12-11 (ChatGPT-login account).
var (
	refused  = []byte(`{"error":{"code":null,"message":"The 'gpt-6.1-sol' model is not supported when using Codex with a ChatGPT account.","param":null,"type":"invalid_request_error"}}`)
	accepted = []byte(`{"error":{"code":null,"message":"Invalid value: 'openwises-model-check'. Supported values are: 'none', 'minimal', 'low', 'medium', 'high', 'xhigh', and 'max'.","param":null,"type":"invalid_request_error"}}`)
)

func TestClassifyProbe(t *testing.T) {
	cases := []struct {
		status int
		body   []byte
		want   Verdict
	}{
		{400, refused, Unsupported},
		{400, accepted, Supported},
		{200, []byte("event: response.completed"), Supported},
		{400, []byte(`{"error":{"message":"bad","type":"invalid_request_error"}}`), Unknown},
		{403, []byte(`{"error":{"message":"This model has no price set on this server"}}`), Unknown},
		{429, refused, Unknown},
		{502, nil, Unknown},
	}
	for i, c := range cases {
		if got := ClassifyProbe(c.status, c.body); got != c.want {
			t.Errorf("case %d: got %v want %v", i, got, c.want)
		}
	}
	var b map[string]any
	if json.Unmarshal(ProbeBody("codex/gpt-6-luna"), &b) != nil || b["model"] != "codex/gpt-6-luna" || b["reasoning"].(map[string]any)["effort"] != ProbeEffort {
		t.Fatalf("probe body %v", b)
	}
}

func catalogue(ids ...string) []byte {
	var d []map[string]any
	for _, id := range ids {
		d = append(d, map[string]any{"id": id, "object": "model", "owned_by": strings.Split(id, "/")[0]})
	}
	b, _ := json.Marshal(map[string]any{"object": "list", "data": d})
	return b
}

// The gateway's catalogue order (newest first), as Hanoi served it 12-11.
var hanoi = []string{"claude/claude-opus-5-5", "codex/gpt-6.2-sol", "codex/gpt-6.2-astra", "codex/gpt-6.1-sol",
	"codex/gpt-6-astra", "codex/gpt-6.1-terra", "codex/gpt-6-sol", "codex/gpt-6-luna", "codex/gpt-5.6-sol",
	"codex/gpt-5.6-terra", "codex/gpt-5.6-luna"}

func hanoiSupport() Support {
	var s Support
	for _, m := range []string{"gpt-6.2-sol", "gpt-6.2-astra", "gpt-6.1-sol", "gpt-6-astra", "gpt-6.1-terra", "gpt-6-sol", "gpt-5.6-sol"} {
		s.Note(m, Unsupported, now-60)
	}
	for _, m := range []string{"gpt-6-luna", "gpt-5.6-terra", "gpt-5.6-luna"} {
		s.Note("codex/"+m, Supported, now-60)
	}
	return s
}

func TestFilterListChatGPTLogin(t *testing.T) {
	out, ok := FilterList(catalogue(hanoi...), hanoiSupport(), now)
	if !ok {
		t.Fatal("not a list")
	}
	l, _ := ParseList(out)
	var ids []string
	if strings.Join(l.Refused, " ") != "gpt-6.2-sol gpt-6.2-astra gpt-6.1-sol gpt-6-astra gpt-6.1-terra gpt-6-sol gpt-5.6-sol" {
		t.Errorf("refused %v", l.Refused)
	}
	for _, e := range l.Data {
		ids = append(ids, e.ID)
		if IsChatGPT(e.ID) && !e.Verified {
			t.Errorf("%s kept but not verified", e.ID)
		}
	}
	want := "claude/claude-opus-5-5 codex/gpt-6-luna codex/gpt-5.6-terra codex/gpt-5.6-luna"
	if strings.Join(ids, " ") != want {
		t.Fatalf("list %v", ids)
	}
	if !strings.Contains(string(out), `"object":"list"`) || !strings.Contains(string(out), `"owned_by":"claude"`) {
		t.Fatalf("other fields lost: %s", out)
	}
	// Stale verdicts are ignored: everything shows again and is probed.
	out, _ = FilterList(catalogue(hanoi...), hanoiSupport(), now+TTL+1)
	if len(ListIDs(out)) != len(hanoi) || !hanoiSupport().NeedsProbe(hanoi, now+TTL+1) || hanoiSupport().NeedsProbe(hanoi, now) {
		t.Fatal("stale handling")
	}
}

func TestFilterListAPIKeyUntouched(t *testing.T) {
	// An API-key vendor's entries are never hidden, even with the same bare
	// name a ChatGPT-login account refuses.
	ids := []string{"openai/gpt-6.1-sol", "openai/gpt-6-luna", "deepseek/deepseek-v4"}
	body := catalogue(ids...)
	out, ok := FilterList(body, hanoiSupport(), now)
	if !ok || string(out) != string(body) || hanoiSupport().NeedsProbe(ids, now) {
		t.Fatalf("API-key list changed: %s", out)
	}
	if _, ok := FilterList([]byte(`{"error":"x"}`), hanoiSupport(), now); ok {
		t.Fatal("non-list accepted")
	}
}

func entries(t *testing.T, ids []string, s Support) List {
	t.Helper()
	out, _ := FilterList(catalogue(ids...), s, now)
	l, ok := ParseList(out)
	if !ok {
		t.Fatal("parse")
	}
	return l
}

func TestDefaultModelPerAccountType(t *testing.T) {
	cases := []struct {
		name, configured string
		ids              []string
		support          Support
		want             string
		replace          bool
	}{
		// ChatGPT login: the owner's refused default is replaced by the first
		// verified model in the gateway's catalogue order.
		{"chatgpt refused default", "gpt-6.1-sol", hanoi, hanoiSupport(), "gpt-6-luna", true},
		// ChatGPT login, nothing verified yet: first model not refused.
		{"chatgpt unverified", "gpt-6.1-sol", hanoi, Support{Models: map[string]Observation{"gpt-6.1-sol": {false, now}}}, "gpt-6.2-sol", true},
		// ChatGPT login, owner's model still offered: kept.
		{"chatgpt supported default", "gpt-5.6-luna", hanoi, hanoiSupport(), "", false},
		{"chatgpt prefixed default", "codex/gpt-6-luna", hanoi, hanoiSupport(), "", false},
		{"chatgpt unknown default", "gpt-9", hanoi, hanoiSupport(), "gpt-6-luna", true},
		// API key: never replaced, whatever the ChatGPT record says.
		{"api key listed", "gpt-6.1-sol", []string{"openai/gpt-6.1-sol", "openai/gpt-6-luna"}, hanoiSupport(), "", false},
		{"api key unlisted", "gpt-7", []string{"openai/gpt-6.1-sol"}, hanoiSupport(), "", false},
		// Mixed node: the bare name was refused on the ChatGPT login (the
		// gateway routed it there) although an API-key vendor lists it too.
		{"mixed refused", "gpt-6.1-sol", append([]string{"openai/gpt-6.1-sol"}, hanoi...), hanoiSupport(), "gpt-6-luna", true},
		// Mixed node: an API-key-only model is kept.
		{"mixed api model", "gpt-4.1", append([]string{"openai/gpt-4.1"}, hanoi...), hanoiSupport(), "", false},
		{"no list", "gpt-6.1-sol", nil, hanoiSupport(), "", false},
	}
	for _, c := range cases {
		got, replace := DefaultModel(c.configured, entries(t, c.ids, c.support))
		if got != c.want || replace != c.replace {
			t.Errorf("%s: got %q %v want %q %v", c.name, got, replace, c.want, c.replace)
		}
	}
}

func TestBare(t *testing.T) {
	for in, want := range map[string]string{"codex/gpt-6-luna": "gpt-6-luna", "OpenAI/x": "x", "gpt-6": "gpt-6", "codex/": "codex/"} {
		if Bare(in) != want {
			t.Errorf("Bare(%q)=%q", in, Bare(in))
		}
	}
}
