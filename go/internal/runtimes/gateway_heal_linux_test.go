//go:build linux

package runtimes

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Node 1.0.41 (P0 2026-12-11): a seat whose ~/.profile block has the public
// node URL is rewritten with the in-machine address and the key it already
// holds; unmanaged lines stay; settings.json drift and a refused /v1/models
// are reported.
func TestHealGatewayProfile(t *testing.T) {
	r := gatewayProfileFixture(t)
	const want, public = "http://127.0.0.1:3427", "https://ows0123456789abcdef.node.example"
	put := func(rel, raw string) {
		p := filepath.Join(r.Home, rel)
		if e := os.MkdirAll(filepath.Dir(p), 0700); e != nil {
			t.Fatal(e)
		}
		_ = os.Chown(filepath.Dir(p), r.OwnerUID, r.OwnerGID)
		if e := os.WriteFile(p, []byte(raw), 0600); e != nil {
			t.Fatal(e)
		}
		if e := os.Chown(p, r.OwnerUID, r.OwnerGID); e != nil {
			t.Fatal(e)
		}
	}
	profile := func() string {
		b, e := os.ReadFile(filepath.Join(r.Home, GatewayProfilePath))
		if e != nil {
			t.Fatal(e)
		}
		return string(b)
	}
	var asked []string
	status := 200
	probe := func(base, key string) int { asked = append(asked, base+" "+key); return status }

	// 1. nothing at all: missing block, not healable (no key anywhere), no probe
	h, e := HealGatewayProfile(r.Home, r.OwnerUID, r.OwnerGID, want, probe)
	if e != nil || strings.Join(h.Codes, ",") != GatewayDriftProfileMissing || len(h.Healed) != 0 || h.Present || h.Probed || len(asked) != 0 {
		t.Fatalf("empty home: %+v %v", h, e)
	}

	// 2. the P0 state: public URL block (as 1.0.35-1.0.40 wrote it), local settings
	put(GatewayProfilePath, "# mine\nexport KEEP=1\n")
	r.BaseURL = public
	if _, e = ApplyGatewayProfile(r); e != nil {
		t.Fatal(e)
	}
	put(ClaudeNativeSettings, `{"env":{"ANTHROPIC_BASE_URL":"`+want+`","ANTHROPIC_API_KEY":"sk-other"}}`)
	if !strings.Contains(profile(), "ANTHROPIC_BASE_URL="+public+"\n") {
		t.Fatal("fixture")
	}
	h, e = HealGatewayProfile(r.Home, r.OwnerUID, r.OwnerGID, want+"/", probe)
	if e != nil || strings.Join(h.Codes, ",") != GatewayDriftProfileBase || strings.Join(h.Healed, ",") != GatewayDriftProfileBase || !h.Present || !h.Probed || h.ModelsStatus != 200 {
		t.Fatalf("public block: %+v %v", h, e)
	}
	got := profile()
	if !strings.HasPrefix(got, "# mine\nexport KEEP=1\n") || strings.Contains(got, public) ||
		!strings.Contains(got, "export ANTHROPIC_BASE_URL="+want+"\n") || !strings.Contains(got, "export OPENAI_BASE_URL="+want+"/v1\n") ||
		strings.Count(got, LegacyGatewayBlockStart) != 1 {
		t.Fatalf("profile after heal:\n%s", strings.ReplaceAll(got, r.OwnKey, "<key>"))
	}
	// the block keeps its own key (special characters round-trip), and the probe used it
	if _, env := gatewayProfileBlock([]byte(got)); env[LegacyAnthropicAPIKeyEnv] != r.OwnKey || env[LegacyOpenAIAPIKeyEnv] != r.OwnKey {
		t.Fatal("key changed by the heal")
	}
	if len(asked) != 1 || asked[0] != want+" "+r.OwnKey {
		t.Fatal("probe did not use the seat own key at the in-machine address")
	}

	// 3. clean now: nothing found, nothing written
	before := got
	h, e = HealGatewayProfile(r.Home, r.OwnerUID, r.OwnerGID, want, probe)
	if e != nil || len(h.Codes) != 0 || len(h.Healed) != 0 || profile() != before {
		t.Fatalf("clean: %+v %v", h, e)
	}

	// 4. settings.json with another address: reported, file untouched
	put(ClaudeNativeSettings, `{"env":{"ANTHROPIC_BASE_URL":"`+public+`/","ANTHROPIC_API_KEY":"sk-other"}}`)
	h, _ = HealGatewayProfile(r.Home, r.OwnerUID, r.OwnerGID, want, nil)
	if strings.Join(h.Codes, ",") != GatewayDriftSettingsBase || len(h.Healed) != 0 || h.Probed {
		t.Fatalf("settings drift: %+v", h)
	}
	put(ClaudeNativeSettings, `{"env":{"ANTHROPIC_BASE_URL":"`+want+`","ANTHROPIC_API_KEY":"sk-other"}}`)

	// 5. /v1/models refused with the own key: reported; 429 / 503 / no answer are not drift
	for st, code := range map[int]string{403: GatewayDriftModels, 401: GatewayDriftModels, 404: GatewayDriftModels, 429: "", 503: "", 0: ""} {
		status = st
		h, _ = HealGatewayProfile(r.Home, r.OwnerUID, r.OwnerGID, want, probe)
		if strings.Join(h.Codes, ",") != code || h.ModelsStatus != st || h.Probed != (st != 0) {
			t.Fatalf("models %d: %+v", st, h)
		}
	}
	status = 200

	// 6. block removed by the user: written again from the settings key at the wanted address
	put(GatewayProfilePath, "# mine\nexport KEEP=1\n")
	h, e = HealGatewayProfile(r.Home, r.OwnerUID, r.OwnerGID, want, probe)
	if e != nil || strings.Join(h.Healed, ",") != GatewayDriftProfileMissing || !h.Written || !h.Present {
		t.Fatalf("missing block: %+v %v", h, e)
	}
	if _, env := gatewayProfileBlock([]byte(profile())); env[LegacyAnthropicBaseURLEnv] != want || env[LegacyAnthropicAPIKeyEnv] != "sk-other" {
		t.Fatal("backfilled block")
	}

	// 7. ambiguous markers: refused, unchanged
	put(GatewayProfilePath, LegacyGatewayBlockStart+"\nexport ANTHROPIC_BASE_URL="+public+"\n")
	before = profile()
	if _, e = HealGatewayProfile(r.Home, r.OwnerUID, r.OwnerGID, want, probe); e == nil || profile() != before {
		t.Fatalf("orphan marker: %v", e)
	}
	if _, e = HealGatewayProfile(r.Home, r.OwnerUID, r.OwnerGID, "", probe); e == nil {
		t.Fatal("empty base accepted")
	}
}

func TestGatewayProfileUnquote(t *testing.T) {
	for _, s := range []string{"", "plain-Value_1", "http://127.0.0.1:3427/v1", "a b", "it's", "'", "''", "x'$(y)'\"z\" \\ `q`", "synthetic'$(not_run);$HOME <value>"} {
		if got, ok := gatewayProfileUnquote(gatewayProfileQuote(s)); !ok || got != s {
			t.Fatalf("%q -> %q -> %q %v", s, gatewayProfileQuote(s), got, ok)
		}
	}
	for _, s := range []string{"'open", "a'b'", "$(x)"} {
		if _, ok := gatewayProfileUnquote(s); ok {
			t.Fatalf("%q accepted", s)
		}
	}
}
