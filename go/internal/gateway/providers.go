package gateway

import (
	"errors"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// Upstreams: API-key vendors and the customer's own model servers, all as
// OpenAI-compatible custom providers.

const nonSpace = `[^` + PySpace + `]`

var (
	// Python re.match with "$" also accepts one trailing "\n".
	reProviderID = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,39}\n?$`)
	reURL        = regexp.MustCompile(`^https?://` + nonSpace + `+\n?$`)
	rePresetCode = regexp.MustCompile(`^[a-z0-9-]+\n?$`)
	rePresetLine = regexp.MustCompile(`^` + sp + `+(` + nonSpace + `.*?)` + sp + `{2,}([a-z0-9-]+)` + sp + `+` + nonSpace + `+ provider add`)
	reLatency    = regexp.MustCompile(`(?i)(\p{Nd}+(?:\.\p{Nd}+)?)` + sp + `*(ms|毫秒|s|秒)`)
)

// AddUpstream adds a custom OpenAI-compatible provider under an id the
// platform picks.
func (c *Client) AddUpstream(providerID, name, url, key, models, anthropicURL string) (string, error) {
	if !reProviderID.MatchString(providerID) {
		return "", valErr("ID 只能用小写字母、数字和 -，例如 gpu-01")
	}
	if PyStrip(name) == "" || strings.Contains(name, "=") {
		return "", valErr("名称不能为空，也不能含 =")
	}
	if !reURL.MatchString(url) {
		return "", valErr("地址要以 http:// 或 https:// 开头")
	}
	args := []string{"provider", "add", PyStrip(name), "url=" + url, "id=" + providerID}
	if key != "" {
		args = append(args, "key="+key)
	}
	if models != "" {
		args = append(args, "models="+models)
	}
	if anthropicURL != "" {
		args = append(args, "anthropic="+anthropicURL)
	}
	return c.run(args...)
}

// AddPreset adds a vendor the gateway knows by name, with an API key.
func (c *Client) AddPreset(preset, key, providerID string) (string, error) {
	if !reProviderID.MatchString(providerID) {
		return "", valErr("ID 只能用小写字母、数字和 -，例如 deepseek-1")
	}
	if !rePresetCode.MatchString(preset) {
		return "", valErr("服务商代号不对")
	}
	return c.run("provider", "add", preset, key, "id="+providerID)
}

// Preset is one vendor the gateway knows: (name, code).
type Preset struct{ Name, Code string }

// Presets lists the vendors the gateway knows.
func (c *Client) Presets() ([]Preset, error) {
	out, err := c.run("presets")
	if err != nil {
		return nil, err
	}
	res := []Preset{}
	for _, line := range PySplitlines(out) {
		if m := rePresetLine.FindStringSubmatch(line); m != nil {
			res = append(res, Preset{m[1], m[2]})
		}
	}
	return res, nil
}

// Healthy runs the gateway healthcheck.
func (c *Client) Healthy() bool {
	_, err := c.run("healthcheck")
	return err == nil
}

// RemoveUpstream removes a provider; one already gone returns "".
func (c *Client) RemoveUpstream(providerID string) (string, error) {
	out, err := c.run("provider", "rm", providerID)
	if err != nil {
		if IsGatewayError(err) {
			low := PyLower(err.Error())
			if strings.Contains(low, "not found") || strings.Contains(low, "no provider") {
				return "", nil
			}
		}
		return "", err
	}
	return out, nil
}

// TestUpstream is (ok, output) from the gateway's one-request-per-API probe.
func (c *Client) TestUpstream(providerID string) (bool, string, error) {
	out, err := c.run("provider", "test", providerID)
	if err != nil {
		if IsGatewayError(err) {
			return false, err.Error(), nil
		}
		return false, "", err
	}
	return true, out, nil
}

// ProviderModels lists the model names the gateway knows for a provider;
// [] on any gateway failure.
func (c *Client) ProviderModels(providerID string) []string {
	out, err := c.run("provider", "models", providerID)
	if err != nil {
		return []string{}
	}
	models := []string{}
	for _, line := range PySplitlines(out) {
		line = PyStrip(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		low := PyLower(line)
		if strings.HasPrefix(low, "model") && (strings.Contains(low, "name") || strings.Contains(low, "id")) {
			continue
		}
		if strings.Trim(line, "-+=| ") == "" {
			continue
		}
		tok := strings.Trim(PySplit(line)[0], "|")
		if tok != "" && !contains(models, tok) {
			models = append(models, tok)
		}
	}
	return models
}

// ProviderRow is one parsed provider: {id, name, type, models, raw}.
type ProviderRow struct {
	ID, Name, Type, Models string
	Raw                    Row
}

var providerHeaderWords = map[string]bool{"ID": true, "NAME": true, "PROVIDER": true, "TYPE": true, "KIND": true, "MODELS": true}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func get(r Row, k string) string { v, _ := r.Get(k); return v }

// ProviderRows is gateway._provider_rows: the current CLI prints one
// headerless line per provider, cells split on 2+ spaces
// (<name>  <id>  <endpoint>  <identity>  <models summary>). A first line with
// at least two known column names is read as a header table instead. Rows
// without an id are skipped.
func ProviderRows(out string) []ProviderRow {
	var lines []string
	for _, l := range PySplitlines(out) {
		if PyStrip(l) != "" {
			lines = append(lines, l)
		}
	}
	rows := []ProviderRow{}
	if len(lines) == 0 {
		return rows
	}
	first := map[string]bool{}
	for _, c := range reSpaces2.Split(PyStrip(lines[0]), -1) {
		first[PyUpper(PyStrip(c))] = true
	}
	known := 0
	for w := range first {
		if providerHeaderWords[w] {
			known++
		}
	}
	if known >= 2 {
		for _, r := range Table(out) {
			pid := PyStrip(firstNonEmpty(get(r, "ID"), get(r, "id"), get(r, "PROVIDER")))
			if pid == "" {
				continue
			}
			rows = append(rows, ProviderRow{
				ID:     pid,
				Name:   firstNonEmpty(get(r, "NAME"), get(r, "name"), pid),
				Type:   firstNonEmpty(get(r, "TYPE"), get(r, "type"), get(r, "KIND"), get(r, "kind")),
				Models: firstNonEmpty(get(r, "MODELS"), get(r, "models")),
				Raw:    r,
			})
		}
		return rows
	}
	for _, l := range lines {
		var cells []string
		for _, c := range reSpaces2.Split(PyStrip(l), -1) {
			cells = append(cells, PyStrip(c))
		}
		if len(cells) < 2 || cells[1] == "" {
			continue
		}
		name, pid := cells[0], cells[1]
		models := ""
		// The summary ("17 of 17 models - fetched ...") is the trailing cell; an
		// endpoint or identity may also contain the word "model", so match the
		// count pattern and prefer the last matching cell.
		for i := len(cells) - 1; i >= 2; i-- {
			if modelsSummary(cells[i]) {
				before, _, _ := strings.Cut(cells[i], "·")
				models = PyStrip(before)
				break
			}
		}
		rows = append(rows, ProviderRow{ID: pid, Name: firstNonEmpty(name, pid), Models: models,
			Raw: Row{Keys: []string{"line"}, Values: []string{PyStrip(l)}}})
	}
	return rows
}

var (
	reSummaryOf    = regexp.MustCompile(`^(?i)\p{Nd}+` + sp + `+of` + sp + `+\p{Nd}+` + sp + `+model`)
	reSummaryPlain = regexp.MustCompile(`^(?i)\p{Nd}+` + sp + `+model`)
)

// modelsSummary is re.search(r"\b\d+(?:\s+of\s+\d+)?\s+models?\b", s, re.I)
// with Python's Unicode \b, \d and \s (RE2 has ASCII \b only).
func modelsSummary(s string) bool {
	rs := []rune(s)
	for i := range rs {
		if !unicode.Is(unicode.Nd, rs[i]) || (i > 0 && IsPyWord(rs[i-1])) {
			continue
		}
		rest := string(rs[i:])
		for _, re := range []*regexp.Regexp{reSummaryOf, reSummaryPlain} {
			loc := re.FindStringIndex(rest)
			if loc == nil {
				continue
			}
			after := []rune(rest[loc[1]:])
			if len(after) == 0 || !IsPyWord(after[0]) {
				return true
			}
			if (after[0] == 's' || after[0] == 'S' || after[0] == 'ſ') && (len(after) == 1 || !IsPyWord(after[1])) {
				return true
			}
		}
	}
	return false
}

// ProvidersStatus is the parsed provider list; empty when none or on error.
func (c *Client) ProvidersStatus() []ProviderRow {
	out, err := c.run("providers")
	if err != nil {
		return []ProviderRow{}
	}
	if strings.Contains(PyLower(out), "no providers yet") {
		return []ProviderRow{}
	}
	return ProviderRows(out)
}

// ParseLatencyMS extracts a latency in milliseconds from probe output.
func ParseLatencyMS(text string) (int64, bool) {
	m := reLatency.FindStringSubmatch(text)
	if m == nil {
		return 0, false
	}
	v, _ := PyFloat(m[1])
	if u := PyLower(m[2]); u == "s" || u == "秒" {
		v *= 1000
	}
	return int64(v), true
}

// ProviderHealth is (ok, latency_ms|nil, output) from a probe with its own
// timeout (30 seconds by default in Python).
func (c *Client) ProviderHealth(providerID string, timeout time.Duration) (bool, *int64, string, error) {
	cmd := append(append([]string(nil), c.Cmd...), "provider", "test", providerID)
	r, err := c.exec().Exec(cmd, nil, timeout)
	switch {
	case errors.Is(err, ErrNotFound):
		return false, nil, "", gwErr("gateway CLI not found: %s", cmd[0])
	case errors.Is(err, ErrTimeout):
		return false, nil, "测试超时（30 秒无响应）", nil
	case err != nil:
		return false, nil, "", err
	}
	out := PyStrip(r.Stdout + r.Stderr)
	low := PyLower(out)
	if r.Code != 0 || strings.Contains(low, "no provider") || strings.Contains(low, "not found") {
		if out == "" {
			out = "exit " + strconv.Itoa(r.Code)
		}
		return false, nil, out, nil
	}
	ok := true
	for _, w := range []string{"failed", "error", "失败", "错误", "timeout"} {
		if strings.Contains(low, w) {
			ok = false
		}
	}
	var lat *int64
	if v, found := ParseLatencyMS(out); found {
		lat = &v
	}
	return ok, lat, out, nil
}

// Providers is the raw provider listing.
func (c *Client) Providers() (string, error) { return c.run("providers") }

// SetAccountCap caps one provider account's usage at pct% (1-99).
func (c *Client) SetAccountCap(provider, account string, pct *Amount) (string, error) {
	n, err := pyIntOf(pct)
	if err != nil {
		return "", err
	}
	if n < 1 || n > 99 {
		return "", valErr("cap pct must be 1-99")
	}
	return c.run("provider", "account-cap", provider, account, strconv.FormatInt(n, 10))
}

// pyIntOf is int(value) for an int/float/str amount (bounded to int64).
func pyIntOf(a *Amount) (int64, error) {
	if a == nil {
		return 0, &TypeError{Msg: "int() argument must be a string, a bytes-like object or a real number, not 'NoneType'"}
	}
	switch a.Kind {
	case AmountFloat:
		if math.IsNaN(a.Float) {
			return 0, valErr("cannot convert float NaN to integer")
		}
		if math.IsInf(a.Float, 0) {
			return 0, &OverflowError{Msg: "cannot convert float infinity to integer"}
		}
		return int64(a.Float), nil
	case AmountInt:
		return strconv.ParseInt(a.Text, 10, 64)
	}
	v, ok := PyInt(a.Text)
	if !ok {
		return 0, valErr("invalid literal for int() with base 10: " + pyRepr(a.Text))
	}
	return v, nil
}

// TypeError and OverflowError mirror the Python exception classes.
type TypeError struct{ Msg string }

func (e *TypeError) Error() string { return e.Msg }

// OverflowError mirrors Python's OverflowError.
type OverflowError struct{ Msg string }

func (e *OverflowError) Error() string { return e.Msg }

// PyInt is int(str) in base 10 (bounded to int64): Unicode whitespace and
// digits, optional sign, single underscores between digits.
func PyInt(s string) (int64, bool) {
	t, ok := asciiNumeric(s)
	if !ok || t == "" {
		return 0, false
	}
	neg := false
	if t[0] == '+' || t[0] == '-' {
		neg, t = t[0] == '-', t[1:]
	}
	t, ok = underscoresBetweenDigits(t)
	if !ok || t == "" || !allDigits(t) {
		return 0, false
	}
	v, err := strconv.ParseInt(t, 10, 64)
	if err != nil {
		return 0, false
	}
	if neg {
		v = -v
	}
	return v, true
}

// PyLower is str.lower() for the cases that differ from strings.ToLower in a
// way that can create or hide an ASCII substring (U+0130 lowers to "i̇").
func PyLower(s string) string {
	if !strings.ContainsRune(s, 0x130) {
		return strings.ToLower(s)
	}
	return strings.ToLower(strings.ReplaceAll(s, "İ", "i̇"))
}

// PyUpper is str.upper() including the multi-letter mappings that can yield
// ASCII header words (ß→SS and the Latin ligatures).
func PyUpper(s string) string {
	r := strings.NewReplacer("ß", "SS", "ﬀ", "FF", "ﬁ", "FI", "ﬂ", "FL", "ﬃ", "FFI", "ﬄ", "FFL", "ﬅ", "ST", "ﬆ", "ST")
	return strings.ToUpper(r.Replace(s))
}
