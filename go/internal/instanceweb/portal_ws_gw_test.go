package instanceweb

import (
	"bytes"
	"strings"
	"testing"
)

// In-workspace API examples (Python, Continue over Remote-SSH) use the
// in-machine proxy address when the server has one; tools that call from
// the user's own computer or a vendor service keep the public URL.
func TestAPIToolsWorkspaceGateway(t *testing.T) {
	tr, err := LoadTranslator()
	if err != nil {
		t.Fatal(err)
	}
	r, err := NewRenderer(tr, nil)
	if err != nil {
		t.Fatal(err)
	}
	data := map[string]any{"lang": "en",
		"g": map[string]any{"gw": "https://gw.example.invalid", "ws_gw": "http://127.0.0.1:3427", "example_model": "gpt-4o",
			"models": "gpt-4o", "ssh": true},
		"u": map[string]any{"ssh_pubkey": "ssh-ed25519 AAAA test"}}
	set, err := r.sets["portal"].Clone()
	if err != nil {
		t.Fatal(err)
	}
	set.Funcs(r.funcs("en", set, data))
	var b bytes.Buffer
	if err := set.ExecuteTemplate(&b, "_api_tools", data); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, want := range []string{`export OPENAI_BASE_URL="http://127.0.0.1:3427/v1"`, "apiBase: http://127.0.0.1:3427/v1",
		"Base URL: https://gw.example.invalid/v1"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q", want)
		}
	}
}
