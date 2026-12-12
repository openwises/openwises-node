//go:build linux

package runtimes

import (
	"encoding/json"
	"strings"
)

// BackfillGatewayProfile (node 1.0.35) writes the managed gateway block of
// the account's ~/.profile once, from the base URL and the seat's own key
// already in its ~/.claude/settings.json (written by the node at
// provisioning). It reports false without an error when the block is
// already there, or when the settings file or either value is missing: the
// seat then gets the block at its next key refresh. Values are never
// returned or logged.
func BackfillGatewayProfile(home string, uid, gid int) (bool, error) {
	before, exists, e := gatewayProfileRead(home, uid, gid)
	if e != nil {
		return false, e
	}
	if exists && strings.Contains(string(before), LegacyGatewayBlockStart) {
		return false, nil
	}
	root, e := gatewayProfileHome(home, uid, gid)
	if e != nil {
		return false, e
	}
	raw, present, e := readSettings(root, ClaudeNativeSettings, uid, gid)
	root.Close()
	if e != nil || !present || len(raw) == 0 {
		return false, nil
	}
	var doc struct {
		Env map[string]any `json:"env"`
	}
	if json.Unmarshal(raw, &doc) != nil {
		return false, nil
	}
	str := func(k string) string { s, _ := doc.Env[k].(string); return strings.TrimSpace(s) }
	base, key := str(LegacyAnthropicBaseURLEnv), str(LegacyAnthropicAPIKeyEnv)
	if key == "" {
		key = str("ANTHROPIC_AUTH_TOKEN")
	}
	if base == "" || key == "" {
		return false, nil
	}
	if _, e = ApplyGatewayProfile(GatewayProfileRequest{Home: home, OwnerUID: uid, OwnerGID: gid, BaseURL: base, OwnKey: key}); e != nil {
		return false, e
	}
	return true, nil
}

// GatewayProfilePresent reports whether the account's ~/.profile carries the
// managed gateway block (false on any read problem).
func GatewayProfilePresent(home string, uid, gid int) bool {
	raw, exists, e := gatewayProfileRead(home, uid, gid)
	return e == nil && exists && strings.Contains(string(raw), LegacyGatewayBlockStart)
}
