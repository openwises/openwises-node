package claudesettings

import (
	"encoding/json"
	"testing"
)

func TestWorkspaceDefaults(t *testing.T) {
	get := func(b []byte) map[string]any {
		t.Helper()
		var m map[string]any
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatalf("%s: %v", b, err)
		}
		return m
	}
	for in, want := range map[string]string{`{}`: "acceptEdits", `{"claudeCode.initialPermissionMode":"auto"}`: "acceptEdits",
		`{"claudeCode.initialPermissionMode":"default"}`: "acceptEdits", `{"claudeCode.initialPermissionMode":"plan","x":1}`: "plan"} {
		out, err := ExtensionPermissionDefault([]byte(in))
		if err != nil || get(out)["claudeCode.initialPermissionMode"] != want {
			t.Errorf("%s -> %s %v", in, out, err)
		}
	}
	for in, want := range map[string]string{`{"env":{"A":"b"}}`: "acceptEdits", `{"permissions":{"defaultMode":"auto","allow":["x"]}}`: "acceptEdits",
		`{"permissions":{"defaultMode":"default"}}`: "acceptEdits", `{"permissions":{"defaultMode":"plan"}}`: "plan",
		`{"permissions":{"defaultMode":"bypassPermissions"}}`: "bypassPermissions"} {
		out, err := NativePermissionDefault([]byte(in))
		p, _ := get(out)["permissions"].(map[string]any)
		if err != nil || p["defaultMode"] != want {
			t.Errorf("%s -> %s %v", in, out, err)
		}
	}
	// Sonnet is the default model; a model the user named is kept.
	for in, want := range map[string]string{`{}`: "sonnet", `{"model":"opus"}`: "opus", `{"model":"claude-opus-4-5","permissions":{"defaultMode":"plan"}}`: "claude-opus-4-5",
		`{"permissions":{"defaultMode":"plan"}}`: "sonnet", `{"permissions":"odd"}`: "sonnet"} {
		out, err := NativePermissionDefault([]byte(in))
		if err != nil || get(out)["model"] != want {
			t.Errorf("model %s -> %s %v", in, out, err)
		}
	}
	if out, _ := NativePermissionDefault([]byte(`{"model":"opus","permissions":{"defaultMode":"plan"}}`)); string(out) != `{"model":"opus","permissions":{"defaultMode":"plan"}}` {
		t.Errorf("user choices rewritten: %s", out)
	}
	if out, _ := NativePermissionDefault([]byte(`{"permissions":{"defaultMode":"auto","allow":["x"]}}`)); get(out)["permissions"].(map[string]any)["allow"] == nil {
		t.Error("other permission keys dropped")
	}
	out, err := TrustProject([]byte(`{"projects":{"/home/u_a/other":{"x":1}},"k":2}`), "/home/u_a/workspace")
	m := get(out)
	ps := m["projects"].(map[string]any)
	if err != nil || ps["/home/u_a/workspace"].(map[string]any)["hasTrustDialogAccepted"] != true || ps["/home/u_a/other"] == nil || m["k"] == nil {
		t.Fatalf("trust: %s %v", out, err)
	}
	again, _ := TrustProject(out, "/home/u_a/workspace")
	if string(again) != string(out) {
		t.Error("not idempotent")
	}
	if _, err := TrustProject([]byte(`[1]`), "/x"); err == nil {
		t.Error("non-object accepted")
	}
}
