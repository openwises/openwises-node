package gateway

import (
	"bytes"
	"encoding/json"
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"

	"openwises/platform/internal/legacybrand"
)

// ImportableTool is one local tool whose sign-in file can be imported.
type ImportableTool struct{ Tool, Name, RelPath, Desc string }

// ImportableTools are the tool config files (relative to the gateway user's
// home) that can be imported.
var ImportableTools = []ImportableTool{
	{"codex", "Codex", ".codex/auth.json", "Codex 的登录凭证"},
	{"claude", "Claude", ".claude/.credentials.json", "Claude 的登录凭证"},
	{"antigravity", "Antigravity", ".antigravity/credentials.json", "Antigravity 的登录凭证"},
}

// EnvKey is one vendor API key environment variable: preset code, env, name.
type EnvKey struct{ Preset, Env, Name string }

// EnvKeyMap lists the API keys scan_env_keys looks for.
var EnvKeyMap = []EnvKey{
	{"openai", "OPENAI_API_KEY", "OpenAI"},
	{"anthropic", "ANTHROPIC_API_KEY", "Anthropic"},
	{"deepseek", "DEEPSEEK_API_KEY", "DeepSeek"},
	{"google", "GOOGLE_API_KEY", "Google Gemini"},
	{"moonshot", "MOONSHOT_API_KEY", "Kimi"},
	{"zhipu", "ZHIPU_API_KEY", "智谱 GLM"},
	{"qwen", "QWEN_API_KEY", "通义千问"},
	{"xai", "XAI_API_KEY", "xAI"},
	{"groq", "GROQ_API_KEY", "Groq"},
	{"mistral", "MISTRAL_API_KEY", "Mistral"},
}

// EnvKeyStatus reports whether one API key variable is set (never its value).
type EnvKeyStatus struct {
	Preset, Name, Env string
	Found             bool
}

// ScanEnvKeys reports which vendor API key variables are set.
func (c *Client) ScanEnvKeys() []EnvKeyStatus {
	out := make([]EnvKeyStatus, 0, len(EnvKeyMap))
	for _, e := range EnvKeyMap {
		out = append(out, EnvKeyStatus{e.Preset, e.Name, e.Env, c.getenv(e.Env) != ""})
	}
	return out
}

// LegacyNativeCLIName is the installed native gateway CLI file name on running
// instances. It is an on-disk name shared with Python and the installer, so it
// keeps the legacy spelling until the binary is renamed in lockstep at cutover.
const LegacyNativeCLIName = legacybrand.GatewayCLIName

// NodeCLIName is the gateway CLI file name on nodes installed by the
// one-command installer (/usr/local/bin/openwises-gateway).
const NodeCLIName = "openwises-gateway"

// ImportContextReady: local paths are valid only for a direct CLI in the web
// user's context; docker/sudo/ssh wrappers can have a different filesystem,
// HOME or account store.
func (c *Client) ImportContextReady() bool {
	if len(c.Cmd) != 1 {
		return false
	}
	b := filepath.Base(c.Cmd[0])
	return b == LegacyNativeCLIName || b == NodeCLIName
}

// AccountSummary is CLI account metadata only, never identities or secrets.
type AccountSummary struct {
	AccountStateKnown   bool
	AccountCount        int
	CurrentAccountKnown bool
	EnabledCount        int
	QuotaExhausted      bool
}

// ImportSource is one scan_importable entry (metadata only; credential
// contents are never opened or returned).
type ImportSource struct {
	ImportableTool
	Path         string
	Exists       bool
	Found        bool
	ContextReady bool
	Imported     bool
	CanImport    bool
	Summary      *AccountSummary
}

func (c *Client) home() string {
	if c.Home != nil {
		return c.Home()
	}
	if h := os.Getenv("HOME"); h != "" {
		return h
	}
	h, _ := os.UserHomeDir()
	return h
}

// ScanImportable inspects local sign-in files (metadata only).
func (c *Client) ScanImportable(includeAccounts bool) []ImportSource {
	home := c.home()
	ready := c.ImportContextReady()
	summaries := map[string]AccountSummary{}
	if includeAccounts {
		summaries = c.importAccountSummaries()
	}
	out := []ImportSource{}
	for _, t := range ImportableTools {
		var p string
		switch t.Tool {
		case "codex":
			p = filepath.Join(firstNonEmpty(c.getenv("CODEX_HOME"), filepath.Join(home, ".codex")), "auth.json")
		case "claude":
			p = filepath.Join(firstNonEmpty(c.getenv("CLAUDE_CONFIG_DIR"), filepath.Join(home, ".claude")), ".credentials.json")
		default:
			p = filepath.Join(home, t.RelPath)
		}
		found := isRegularNotLink(p)
		readable := found && syscall.Access(p, 4) == nil
		src := ImportSource{ImportableTool: t, Path: p, Exists: readable && ready, Found: found, ContextReady: ready}
		if s, ok := summaries[t.Tool]; ok {
			s := s
			src.Summary = &s
			src.Imported = s.CurrentAccountKnown
			src.CanImport = readable && ready && s.AccountStateKnown && !s.CurrentAccountKnown
		}
		out = append(out, src)
	}
	return out
}

func isRegularNotLink(p string) bool {
	if fi, err := os.Lstat(p); err != nil || fi.Mode()&os.ModeSymlink != 0 {
		return false
	}
	fi, err := os.Stat(p)
	return err == nil && fi.Mode().IsRegular()
}

// ImportUnconfirmed is the only message an uncertain import may show.
const ImportUnconfirmed = "未能确认导入结果，请先核对网关账号和原工具登录状态，勿直接重试。"

// pyJSON decodes like Python json.loads for the shapes used here: NaN and
// ±Infinity are accepted (mapped to numbers that compare with 0 the same way).
func pyJSON(text string) (any, bool) {
	var b strings.Builder
	inStr, esc := false, false
	for i := 0; i < len(text); i++ {
		ch := text[i]
		if inStr {
			b.WriteByte(ch)
			if esc {
				esc = false
			} else if ch == '\\' {
				esc = true
			} else if ch == '"' {
				inStr = false
			}
			continue
		}
		switch {
		case ch == '"':
			inStr = true
			b.WriteByte(ch)
		case strings.HasPrefix(text[i:], "-Infinity"):
			b.WriteString("-1e999")
			i += len("-Infinity") - 1
		case strings.HasPrefix(text[i:], "Infinity"):
			b.WriteString("1e999")
			i += len("Infinity") - 1
		case strings.HasPrefix(text[i:], "NaN"):
			b.WriteString("1") // NaN <= 0 is False, like any positive number
			i += len("NaN") - 1
		default:
			b.WriteByte(ch)
		}
	}
	d := json.NewDecoder(bytes.NewReader([]byte(b.String())))
	d.UseNumber()
	var v any
	if err := d.Decode(&v); err != nil {
		return nil, false
	}
	if d.More() {
		return nil, false
	}
	return v, true
}

func numberLE0(v any) (isNum, le bool) {
	switch x := v.(type) {
	case bool:
		return true, !x
	case json.Number:
		f, _, err := big.ParseFloat(string(x), 10, 64, big.ToNearestEven)
		if err != nil {
			// Out of big.Float range: decide by sign of the text.
			return true, strings.HasPrefix(string(x), "-") || strings.Trim(string(x), "0.eE+-") == ""
		}
		return true, f.Sign() <= 0
	}
	return false, false
}

// importAccountSummaries is gateway._import_account_summaries.
func (c *Client) importAccountSummaries() map[string]AccountSummary {
	out, err := c.run("accounts", "--json")
	if err != nil {
		return map[string]AccountSummary{}
	}
	v, ok := pyJSON(out)
	rows, isList := v.([]any)
	if !ok || !isList {
		return map[string]AccountSummary{}
	}
	result := map[string]AccountSummary{}
	for _, t := range ImportableTools {
		var accounts, enabled []map[string]any
		for _, r := range rows {
			m, ok := r.(map[string]any)
			if ok && m["agent"] == t.Tool {
				accounts = append(accounts, m)
				if m["on"] == true {
					enabled = append(enabled, m)
				}
			}
		}
		exhausted := 0
		for _, r := range enabled {
			ws, ok := pyIterWindows(r["windows"])
			if !ok {
				return map[string]AccountSummary{} // TypeError: not iterable
			}
			for _, w := range ws {
				wm, ok := w.(map[string]any)
				if !ok {
					continue
				}
				rem, present := wm["remaining"]
				if !present {
					continue
				}
				if isNum, le := numberLE0(rem); isNum && le {
					exhausted++
					break
				}
			}
		}
		current := false
		for _, a := range accounts {
			if a["active"] == true {
				current = true
			}
		}
		result[t.Tool] = AccountSummary{true, len(accounts), current, len(enabled),
			len(enabled) > 0 && exhausted == len(enabled)}
	}
	return result
}

// pyIterWindows is `for w in r.get("windows", []) or []` over a JSON value.
func pyIterWindows(v any) ([]any, bool) {
	switch x := v.(type) {
	case nil:
		return nil, true
	case []any:
		return x, true
	case map[string]any:
		keys := make([]any, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		return keys, true
	case string:
		out := []any{}
		for _, r := range x {
			out = append(out, string(r))
		}
		return out, true
	case bool:
		return nil, !x
	case json.Number:
		if f, _, err := big.ParseFloat(string(x), 10, 64, big.ToNearestEven); err == nil && f.Sign() == 0 {
			return nil, true // zero is falsy
		}
		return nil, false
	}
	return nil, false
}

var (
	reANSI            = regexp.MustCompile("\x1b\\[[0-?]*[ -/]*[@-~]")
	reReceiptAdded    = regexp.MustCompile(`^✓ added .+$`)
	reReceiptUpdated  = regexp.MustCompile(`^✓ .+ · in openwises-gateway already, now with this sign-in$`)
	reReceiptExisting = regexp.MustCompile(`^= .+ · in openwises-gateway already with this sign-in, left as it is$`)
)

// ImportReceipt is gateway._import_receipt: the exact CLI v0.1.1277 receipt
// contract ("added", "updated" or "exists"), or "" when unconfirmed.
func ImportReceipt(out, tool string) string {
	clean := reANSI.ReplaceAllString(out, "")
	var statuses []string
	footer := false
	for _, raw := range PySplitlines(clean) {
		line := PyStrip(raw)
		switch {
		case line == "see them: openwises-gateway accounts "+tool:
			footer = true
		case strings.HasPrefix(line, "✗"):
			return ""
		case reReceiptAdded.MatchString(line):
			statuses = append(statuses, "added")
		case reReceiptUpdated.MatchString(line):
			statuses = append(statuses, "updated")
		case reReceiptExisting.MatchString(line):
			statuses = append(statuses, "exists")
		case line != "" && !strings.HasPrefix(line, "!"):
			return ""
		}
	}
	if !footer || len(statuses) == 0 {
		return ""
	}
	for _, want := range []string{"added", "updated"} {
		if contains(statuses, want) {
			return want
		}
	}
	return "exists"
}

// ImportAccounts imports only a currently advertised local source and returns
// a safe receipt. CLI output and stderr are never surfaced (they may contain
// credential JSON); an uncertain result is ImportUnconfirmed.
func (c *Client) ImportAccounts(tool, path string) (string, error) {
	var src *ImportSource
	for _, s := range c.ScanImportable(true) {
		if s.Tool == tool {
			s := s
			src = &s
			break
		}
	}
	if src == nil {
		return "", &Error{Msg: "不支持的导入工具。"}
	}
	if !src.ContextReady {
		return "", &Error{Msg: "网关执行环境与本地配置路径未核对，暂不能一键导入。"}
	}
	if path != src.Path || !src.Exists {
		return "", &Error{Msg: "配置文件不可读取或路径已变化，请刷新页面后核对。"}
	}
	if src.Imported {
		return "exists", nil
	}
	if !src.CanImport {
		return "", &Error{Msg: "当前账号状态无法核对，暂不能导入。"}
	}
	out, err := c.run("accounts", "import", tool, src.Path, "--yes")
	if err != nil {
		return "", &Error{Msg: ImportUnconfirmed}
	}
	receipt := ImportReceipt(out, tool)
	if receipt == "" {
		return "", &Error{Msg: ImportUnconfirmed}
	}
	return receipt, nil
}
