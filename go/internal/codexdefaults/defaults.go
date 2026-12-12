// Package codexdefaults defines four missing-value defaults, never a general
// permissions override or filesystem/root grant.
package codexdefaults

import "encoding/json"

type Edit struct{ KeyPath, ValueJSON string }

func Missing(before map[string]any) []Edit {
	var edits []Edit
	add := func(key, value string) { edits = append(edits, Edit{key, value}) }
	if _, selected := before["web_search"]; !selected {
		add("web_search", `"live"`)
	}
	if _, selected := before["approval_policy"]; !selected {
		add("approval_policy", `"on-request"`)
	}
	mode, selected := before["sandbox_mode"]
	_, namedProfile := before["default_permissions"]
	_, namedPolicies := before["permissions"]
	if !selected && !namedProfile && !namedPolicies {
		mode = "workspace-write"
		add("sandbox_mode", `"workspace-write"`)
	}
	if mode == "workspace-write" && !namedProfile && !namedPolicies {
		if existing, selected := before["sandbox_workspace_write"]; !selected {
			add("sandbox_workspace_write.network_access", "true")
		} else if table, valid := existing.(map[string]any); valid {
			if _, selected := table["network_access"]; !selected {
				add("sandbox_workspace_write.network_access", "true")
			}
		}
	}
	return edits
}

// WithDefaults does not mutate or alias a changed nested table from before.
func WithDefaults(before map[string]any) map[string]any {
	after := map[string]any{}
	for key, value := range before {
		after[key] = value
	}
	for _, edit := range Missing(before) {
		var value any
		_ = json.Unmarshal([]byte(edit.ValueJSON), &value) // fixed constants above
		if edit.KeyPath == "sandbox_workspace_write.network_access" {
			table := map[string]any{}
			if old, valid := before["sandbox_workspace_write"].(map[string]any); valid {
				for key, value := range old {
					table[key] = value
				}
			}
			table["network_access"] = value
			after["sandbox_workspace_write"] = table
		} else {
			after[edit.KeyPath] = value
		}
	}
	return after
}
