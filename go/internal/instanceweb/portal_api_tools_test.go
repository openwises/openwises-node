package instanceweb

import (
	"bytes"
	"strings"
	"testing"
)

// The API tab's tool cards (Python, Continue, Cursor / Cline, VS Code) share
// one SSH gate in _api_tools.tmpl (owner 2026-11-11, Python included): open
// when the plan has Remote-SSH and a key is bound, locked when the plan has
// Remote-SSH but no key, hidden without Remote-SSH.

var ideTools = []struct{ id, name string }{{"python", "Python"}, {"continue", "Continue"}, {"cursor", "Cursor / Cline"}, {"vscode", "VS Code"}}

func renderAPITools(t *testing.T, lang string, ssh bool, pubkey string) string {
	t.Helper()
	tr, err := LoadTranslator()
	if err != nil {
		t.Fatal(err)
	}
	r, err := NewRenderer(tr, nil)
	if err != nil {
		t.Fatal(err)
	}
	data := map[string]any{"lang": lang,
		"g": map[string]any{"gw": "https://gw.example.invalid", "example_model": "gpt-4o", "models": "gpt-4o", "ssh": ssh},
		"u": map[string]any{"ssh_pubkey": pubkey}}
	set, err := r.sets["portal"].Clone()
	if err != nil {
		t.Fatal(err)
	}
	set.Funcs(r.funcs(lang, set, data))
	var b bytes.Buffer
	if err := set.ExecuteTemplate(&b, "_api_tools", data); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func TestAPIToolsIDEGate(t *testing.T) {
	for _, lang := range []string{"zh", "en"} {
		lock, note := "需先完成本机 SSH 设置才能使用", "需要较新版本的 VS Code"
		if lang == "en" {
			lock, note = "Finish the SSH setup on this computer first", "Requires a recent VS Code"
		}
		open := renderAPITools(t, lang, true, "ssh-ed25519 AAAA test")
		locked := renderAPITools(t, lang, true, "")
		hidden := renderAPITools(t, lang, false, "")
		for _, tool := range ideTools {
			card := "toggleTool('tool-" + tool.id + "')"
			detail := `<div id="tool-` + tool.id + `"`
			name := `<div style="font-weight:600">` + tool.name + `</div>`
			if !strings.Contains(open, card) || !strings.Contains(open, detail) || !strings.Contains(open, `copyText('cfg-`+tool.id+`'`) {
				t.Errorf("%s open: %s card/detail/copy missing", lang, tool.id)
			}
			for st, out := range map[string]string{"locked": locked, "hidden": hidden} {
				if strings.Contains(out, card) || strings.Contains(out, detail) || strings.Contains(out, "cfg-"+tool.id) {
					t.Errorf("%s %s: %s steps or config rendered", lang, st, tool.id)
				}
			}
			if !strings.Contains(locked, name) {
				t.Errorf("%s locked: %s card missing", lang, tool.id)
			}
			if strings.Contains(hidden, name) {
				t.Errorf("%s hidden: %s card rendered", lang, tool.id)
			}
		}
		if n := strings.Count(locked, `data-ide-gate="locked"`); n != len(ideTools) {
			t.Errorf("%s locked: %d locked cards, want %d", lang, n, len(ideTools))
		}
		if n := strings.Count(locked, `href="#ssh-setup"`); n != len(ideTools) || strings.Count(locked, lock) != len(ideTools) {
			t.Errorf("%s locked: want %d #ssh-setup links with %q:\n%s", lang, len(ideTools), lock, locked)
		}
		for st, out := range map[string]string{"open": open, "hidden": hidden} {
			if strings.Contains(out, "data-ide-gate") || strings.Contains(out, lock) {
				t.Errorf("%s %s: lock hint rendered", lang, st)
			}
		}
		if !strings.Contains(open, "Base URL: https://gw.example.invalid/v1") || !strings.Contains(open, note) ||
			!strings.Contains(open, "Manage Models") {
			t.Errorf("%s open: VS Code steps incomplete:\n%s", lang, open)
		}
		// Python steps run inside the cloud workspace (ssh first), and the
		// plain routing line shows only with the steps.
		plain := "只有编辑器和 AI 请求经过你的云端工作区，其他上网不受影响。"
		if lang == "en" {
			plain = "Only your editor and AI requests go through your cloud workspace; the rest of your internet use is unaffected."
		}
		if !strings.Contains(open, "ssh openwises\npip install openai\nexport OPENAI_BASE_URL=") || !strings.Contains(open, plain) {
			t.Errorf("%s open: python workspace steps or routing line missing:\n%s", lang, open)
		}
		for st, out := range map[string]string{"locked": locked, "hidden": hidden} {
			if strings.Contains(out, plain) || strings.Contains(out, "OPENAI_BASE_URL") {
				t.Errorf("%s %s: API steps rendered", lang, st)
			}
		}
	}
}

func TestSSHHostAliasIsOpenWises(t *testing.T) {
	a := &App{Settings: &Settings{SSHHost: "ssh.example.invalid", SSHPort: 22, SSHUserPrefix: "u_"}}
	g := a.guideContext("erin", "k", "", true)
	if g["ssh_alias"] != "openwises" || !strings.HasPrefix(g["ssh_config"].(string), "Host openwises\n") {
		t.Fatalf("alias %v config %q", g["ssh_alias"], g["ssh_config"])
	}
}
