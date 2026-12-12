//go:build linux

package runtimes

import (
	"encoding/json"
	"strings"
)

// Seat gateway drift codes (node 1.0.40, P0 2026-12-11: seats provisioned on
// 1.0.35-1.0.39 got the public node URL in ~/.profile while
// ~/.claude/settings.json had the in-machine address; through the public URL
// the seat got 403 and Desktop could not read the models).
const (
	// GatewayDriftProfileMissing: ~/.profile has no managed gateway block.
	GatewayDriftProfileMissing = "profile_block_missing"
	// GatewayDriftProfileBase: the block points at another base URL.
	GatewayDriftProfileBase = "profile_base_url"
	// GatewayDriftSettingsBase: ~/.claude/settings.json points at another base URL.
	GatewayDriftSettingsBase = "settings_base_url"
	// GatewayDriftModels: GET <base>/v1/models with the seat own key is not 200.
	GatewayDriftModels = "models_not_200"
)

// GatewayHeal is one seat check (no key, no path).
type GatewayHeal struct {
	// Present: the managed block is in ~/.profile after the call.
	Present bool
	// Written: the missing block was written from the seat settings (backfill).
	Written bool
	// Codes: what was wrong before healing; Healed: the codes fixed here.
	Codes  []string
	Healed []string
	// ModelsStatus: HTTP status of the probe (0 = not probed or no answer).
	ModelsStatus int
	// Probed: the probe ran and got an HTTP answer.
	Probed bool
}

// GatewayProbe asks GET <base>/v1/models with the seat own key and returns
// the HTTP status (0 = no answer). It must never log or return the key.
type GatewayProbe func(base, key string) int

// gatewayProfileUnquote reverses gatewayProfileQuote ("" , false when the
// value is not one this writer could have produced).
func gatewayProfileUnquote(s string) (string, bool) {
	if !strings.Contains(s, "'") {
		return s, gatewayProfileQuote(s) == s || s == ""
	}
	var out strings.Builder
	rest := s
	for rest != "" {
		switch {
		case strings.HasPrefix(rest, "\"'\""):
			out.WriteByte(0x27)
			rest = rest[3:]
		case rest[0] == 0x27:
			end := strings.IndexByte(rest[1:], 0x27)
			if end < 0 {
				return "", false
			}
			out.WriteString(rest[1 : 1+end])
			rest = rest[2+end:]
		default:
			return "", false
		}
	}
	return out.String(), true
}

// gatewayProfileBlock reads the managed block values of ~/.profile bytes.
func gatewayProfileBlock(raw []byte) (present bool, env map[string]string) {
	env = map[string]string{}
	inside := false
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSuffix(line, "\r")
		if strings.HasPrefix(line, LegacyGatewayBlockPrefix) {
			inside, present = true, true
			continue
		}
		if strings.HasPrefix(line, LegacyGatewayBlockEnd) {
			inside = false
			continue
		}
		if !inside || !strings.HasPrefix(line, "export ") {
			continue
		}
		name, value, ok := strings.Cut(strings.TrimPrefix(line, "export "), "=")
		if !ok {
			continue
		}
		if v, ok := gatewayProfileUnquote(value); ok {
			env[name] = v
		}
	}
	return present, env
}

// gatewaySettingsEnv reads env.ANTHROPIC_BASE_URL and the key of the seat
// ~/.claude/settings.json ("" when absent or unreadable).
func gatewaySettingsEnv(home string, uid, gid int) (base, key string) {
	root, e := gatewayProfileHome(home, uid, gid)
	if e != nil {
		return "", ""
	}
	raw, present, e := readSettings(root, ClaudeNativeSettings, uid, gid)
	root.Close()
	if e != nil || !present || len(raw) == 0 {
		return "", ""
	}
	var doc struct {
		Env map[string]any `json:"env"`
	}
	if json.Unmarshal(raw, &doc) != nil {
		return "", ""
	}
	str := func(k string) string { s, _ := doc.Env[k].(string); return strings.TrimSpace(s) }
	key = str(LegacyAnthropicAPIKeyEnv)
	if key == "" {
		key = str("ANTHROPIC_AUTH_TOKEN")
	}
	return strings.TrimRight(str(LegacyAnthropicBaseURLEnv), "/"), key
}

// HealGatewayProfile checks one seat home against wantBase, the single seat
// gateway address of this node (gatewaybaseurl.SeatBase), and heals what it
// safely can as root:
//
//   - no managed block: written from the seat settings (the 1.0.35 backfill);
//   - block with another base URL: rewritten with wantBase and the key that
//     is already in the block (no key comes from or goes to the caller);
//   - settings.json with another base URL: reported only (the web rewrites
//     it through the Claude configurer, the one writer of that file);
//   - probe (optional): GET wantBase/v1/models with the seat own key.
//
// Unmanaged bytes of ~/.profile are preserved (ApplyGatewayProfile).
func HealGatewayProfile(home string, uid, gid int, wantBase string, probe GatewayProbe) (GatewayHeal, error) {
	var out GatewayHeal
	want := strings.TrimRight(wantBase, "/")
	if want == "" {
		return out, ErrGatewayProfileInput
	}
	raw, _, e := gatewayProfileRead(home, uid, gid)
	if e != nil {
		return out, e
	}
	present, env := gatewayProfileBlock(raw)
	setBase, setKey := gatewaySettingsEnv(home, uid, gid)
	key := env[LegacyAnthropicAPIKeyEnv]
	add := func(list *[]string, code string) { *list = append(*list, code) }
	switch {
	case !present:
		add(&out.Codes, GatewayDriftProfileMissing)
		if setKey != "" {
			if _, e = ApplyGatewayProfile(GatewayProfileRequest{Home: home, OwnerUID: uid, OwnerGID: gid, BaseURL: want, OwnKey: setKey}); e != nil {
				return out, e
			}
			out.Written, key = true, setKey
			add(&out.Healed, GatewayDriftProfileMissing)
		}
	case env[LegacyAnthropicBaseURLEnv] != want || env[LegacyOpenAIBaseURLEnv] != want+"/v1":
		add(&out.Codes, GatewayDriftProfileBase)
		if key == "" {
			key = setKey
		}
		if key != "" {
			if _, e = ApplyGatewayProfile(GatewayProfileRequest{Home: home, OwnerUID: uid, OwnerGID: gid, BaseURL: want, OwnKey: key}); e != nil {
				return out, e
			}
			add(&out.Healed, GatewayDriftProfileBase)
		}
	}
	if setBase != "" && setBase != want {
		add(&out.Codes, GatewayDriftSettingsBase)
	}
	out.Present = GatewayProfilePresent(home, uid, gid)
	if probe != nil && key != "" {
		if st := probe(want, key); st != 0 {
			out.Probed, out.ModelsStatus = true, st
			// 401/403/404: the seat address or key is wrong. Other answers
			// (429 allowance used up, 5xx gateway restarting) are not a
			// configuration drift; the status is still returned.
			if st == 401 || st == 403 || st == 404 {
				add(&out.Codes, GatewayDriftModels)
			}
		}
	}
	return out, nil
}
