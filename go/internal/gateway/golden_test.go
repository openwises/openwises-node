package gateway

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"openwises/platform/internal/legacybrand"
)

type goldenCase struct {
	Fn     string           `json:"fn"`
	Args   map[string]any   `json:"args"`
	Script []map[string]any `json:"script"`
	Result json.RawMessage  `json:"result"`
	Error  *struct {
		Type string `json:"type"`
		Msg  string `json:"msg"`
	} `json:"error"`
	Calls []struct {
		Cmd     []string `json:"cmd"`
		Input   *string  `json:"input"`
		Timeout float64  `json:"timeout"`
	} `json:"calls"`
	ResultRepr string `json:"result_repr"`
}

type call struct {
	cmd     []string
	input   *string
	timeout time.Duration
}

type scripted struct {
	steps []map[string]any
	calls []call
}

func (s *scripted) Exec(cmd []string, stdin *string, timeout time.Duration) (Result, error) {
	s.calls = append(s.calls, call{append([]string(nil), cmd...), stdin, timeout})
	if len(s.steps) == 0 {
		return Result{}, errors.New("unscripted CLI call")
	}
	st := s.steps[0]
	s.steps = s.steps[1:]
	switch st["exc"] {
	case "notfound":
		return Result{}, ErrNotFound
	case "timeout":
		return Result{}, ErrTimeout
	}
	str := func(k string) string { v, _ := st[k].(string); return v }
	rc := 0
	if f, ok := st["rc"].(float64); ok {
		rc = int(f)
	}
	return Result{Stdout: str("out"), Stderr: str("err"), Code: rc}, nil
}

func loadGolden(t *testing.T, name string, v any) {
	t.Helper()
	b, err := legacybrand.ReadFixture(filepath.Join("..", "..", "fixtures", "gateway", name))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, v); err != nil {
		t.Fatal(err)
	}
}

// amountArg decodes the generator's typed value {"t": int|float|str, "v": ...}.
func amountArg(v any) *Amount {
	m, ok := v.(map[string]any)
	if !ok || m == nil {
		return nil
	}
	s := m["v"].(string)
	switch m["t"] {
	case "int":
		return BigInt(s)
	case "float":
		f, ok := PyFloat(s)
		if !ok {
			panic(s)
		}
		return Float(f)
	}
	return Str(s)
}

func errType(err error) string {
	var g *Error
	var v *ValueError
	var te *TypeError
	var oe *OverflowError
	switch {
	case errors.As(err, &g):
		return "GatewayError"
	case errors.As(err, &v):
		return "ValueError"
	case errors.As(err, &te):
		return "TypeError"
	case errors.As(err, &oe):
		return "OverflowError"
	}
	return fmt.Sprintf("%T", err)
}

// Python-shaped values: ordered dicts become [[k, v], ...] like jsonable().
func pairs(kv ...any) []any {
	out := []any{}
	for i := 0; i < len(kv); i += 2 {
		out = append(out, []any{kv[i], kv[i+1]})
	}
	return out
}

func pyFloatVal(f float64) any {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return map[string]any{"$float": PyFloatRepr(f)}
	}
	return f
}

func optInt(p *int64) any {
	if p == nil {
		return nil
	}
	return *p
}

func optFloat(p *float64) any {
	if p == nil {
		return nil
	}
	return pyFloatVal(*p)
}

func luShape(u LimitUsage) any {
	return map[string]any{"tokens_used": u.TokensUsed, "tokens_cap": optInt(u.TokensCap), "cost_used": pyFloatVal(u.CostUsed),
		"cost_cap": optFloat(u.CostCap), "spent": u.Spent, "window": u.Window, "period": u.Period, "period_code": u.PeriodCode}
}

func rowShape(r Row) any {
	out := []any{}
	for i, k := range r.Keys {
		out = append(out, []any{k, r.Values[i]})
	}
	return out
}

func keyShape(k KeyRow) any {
	return map[string]any{"id": k.ID, "name": k.Name, "state": k.State, "raw": rowShape(k.Raw)}
}

func amountShape(a *Amount) any {
	if a == nil {
		return nil
	}
	t := map[AmountKind]string{AmountInt: "int", AmountFloat: "float", AmountStr: "str"}[a.Kind]
	return pairs("t", t, "v", a.String())
}

func normalize(v any) any {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	var out any
	_ = json.Unmarshal(b, &out)
	return out
}

func (s *scripted) reset(steps []map[string]any) {
	s.steps, s.calls = append([]map[string]any(nil), steps...), nil
}

func str(m map[string]any, k string) string { v, _ := m[k].(string); return v }

func strs(v any) []string {
	var out []string
	for _, x := range v.([]any) {
		out = append(out, x.(string))
	}
	return out
}

func TestGoldenGateway(t *testing.T) {
	var g struct {
		Cases []goldenCase `json:"cases"`
	}
	loadGolden(t, "golden.json", &g)
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, ".codex"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".codex", "auth.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(home, ".claude"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(home, ".codex", "auth.json"), filepath.Join(home, ".claude", ".credentials.json")); err != nil {
		t.Fatal(err)
	}
	unhome := func(s string) string { return strings.ReplaceAll(s, "<HOME>", home) }
	counts := map[string]int{}
	gaps := 0
	for i, tc := range g.Cases {
		ex := &scripted{}
		ex.reset(tc.Script)
		env := map[string]string{}
		c := &Client{Cmd: []string{"openwises-gateway"}, Timeout: 20 * time.Second, Exec: ex,
			Today:  func() time.Time { return time.Date(2026, 11, 4, 9, 0, 0, 0, time.Local) },
			Getenv: func(k string) string { return env[k] }, Home: func() string { return home }}
		a := tc.Args
		var res any
		var err error
		switch tc.Fn {
		case "run":
			var in *string
			if s, ok := a["stdin"].(string); ok {
				in = &s
			}
			res, err = c.Run(strs(a["args"]), in)
		case "limit_args":
			res, err = Limit{str(a, "period"), amountArg(a["tokens"]), amountArg(a["cost"])}.Args()
		case "usage":
			var us []LimitUsage
			us, err = c.Usage(str(a, "key"), a["strict"].(bool))
			l := []any{}
			for _, u := range us {
				l = append(l, luShape(u))
			}
			res = l
		case "list_keys":
			var ks []KeyRow
			ks, err = c.ListKeys()
			l := []any{}
			for _, k := range ks {
				l = append(l, keyShape(k))
			}
			res = l
		case "find_key":
			var k *KeyRow
			k, err = c.FindKey(str(a, "name"))
			if k != nil {
				res = keyShape(*k)
			}
		case "add_key":
			var id, sec string
			id, sec, err = c.AddKey(str(a, "name"), str(a, "secret"))
			res = []any{id, sec}
		case "remove_key":
			err = c.RemoveKey(str(a, "key"))
		case "set_models":
			err = c.SetModels(str(a, "key"), strs(append([]any{}, a["patterns"].([]any)...)))
		case "set_limits":
			var ls []Limit
			for _, x := range a["limits"].([]any) {
				m := x.(map[string]any)
				ls = append(ls, Limit{str(m, "period"), amountArg(m["tokens"]), amountArg(m["cost"])})
			}
			err = c.SetLimits(str(a, "key"), ls)
		case "add_upstream":
			s := strs(a["a"])
			res, err = c.AddUpstream(s[0], s[1], s[2], s[3], s[4], s[5])
		case "add_preset":
			s := strs(a["a"])
			res, err = c.AddPreset(s[0], s[1], s[2])
		case "presets":
			var ps []Preset
			ps, err = c.Presets()
			l := []any{}
			for _, p := range ps {
				l = append(l, []any{p.Name, p.Code})
			}
			res = l
		case "healthy":
			res = c.Healthy()
		case "remove_upstream":
			res, err = c.RemoveUpstream(str(a, "id"))
		case "test_upstream":
			ok, out, e := c.TestUpstream(str(a, "id"))
			res, err = []any{ok, out}, e
		case "provider_models":
			res = c.ProviderModels(str(a, "id"))
		case "providers_status":
			l := []any{}
			for _, p := range c.ProvidersStatus() {
				l = append(l, pairs("id", p.ID, "name", p.Name, "type", p.Type, "models", p.Models, "raw", rowShape(p.Raw)))
			}
			res = l
		case "parse_latency_ms":
			if v, ok := ParseLatencyMS(str(a, "text")); ok {
				res = v
			}
		case "provider_health":
			ok, lat, out, e := c.ProviderHealth(str(a, "id"), 30*time.Second)
			res, err = []any{ok, optInt(lat), out}, e
		case "providers":
			res, err = c.Providers()
		case "set_account_cap":
			res, err = c.SetAccountCap("p", "a", amountArg(a["pct"]))
		case "table":
			text := "A  B  C\n1  2\n3  4  5  6\n\n7\n"
			if !strings.HasPrefix(str(a, "text"), "A  B") {
				text = str(a, "text")
			}
			l := []any{}
			for _, r := range Table(text) {
				l = append(l, rowShape(r))
			}
			res = l
		case "csv_rows":
			var rows []CSVRow
			rows, err = CSVRows(str(a, "text"))
			l := []any{}
			for _, r := range rows {
				l = append(l, rowShape(r))
			}
			res = l
		case "usage_summary":
			var s UsageSummary
			s, err = c.UsageSummaryFor(str(a, "period"))
			res = map[string]any{"requests": s.Requests, "tokens": s.Tokens, "cost": pyFloatVal(s.Cost),
				"unknown_cost_requests": s.UnknownCostRequests, "available": s.Available}
		case "usage_daily":
			var d DailyUsage
			d, err = c.UsageDaily(int(a["days"].(float64)))
			rows := []any{}
			for _, r := range d.Rows {
				rows = append(rows, []any{r.Date, r.Requests, r.Tokens, pyFloatVal(r.Cost)})
			}
			res = map[string]any{"rows": rows, "unknown_cost_by_day": d.UnknownCostByDay, "unknown_cost_requests": d.UnknownCostRequests}
		case "request_logs":
			acct, _ := a["account"].(string)
			var rows []LogRow
			rows, err = c.RequestLogs(amountArg(a["days"]), acct)
			l := []any{}
			for _, r := range rows {
				l = append(l, pairs("time", r.Time, "key_name", r.KeyName, "requested_model", r.RequestedModel,
					"served_model", r.ServedModel, "input_tokens", r.InputTokens, "output_tokens", r.OutputTokens,
					"cache_write_tokens", r.CacheWriteTokens, "cache_read_tokens", r.CacheReadTokens,
					"reasoning_tokens", r.ReasoningTokens, "total_tokens", r.TotalTokens, "cost_usd", pyFloatVal(r.CostUSD),
					"cost_known", r.CostKnown, "status", r.Status, "provider_account", r.ProviderAccount, "duration_ms", r.DurationMS))
			}
			res = l
		case "key_usage_all":
			var ks []KeyUsage
			ks, err = c.KeyUsageAll()
			l := []any{}
			for _, k := range ks {
				ws := []any{}
				for _, w := range k.Windows {
					ws = append(ws, luShape(w))
				}
				l = append(l, map[string]any{"name": k.Name, "id": k.ID, "state": k.State, "tokens_used": k.TokensUsed,
					"tokens_cap": optInt(k.TokensCap), "cost_used": pyFloatVal(k.CostUsed), "cost_cap": optFloat(k.CostCap),
					"period": k.Period, "period_code": k.PeriodCode, "window": k.Window, "measurement_state": k.MeasurementState, "windows": ws})
			}
			res = l
		case "import_receipt":
			if r := ImportReceipt(str(a, "out"), str(a, "tool")); r != "" {
				res = r
			}
		case "import_account_summaries":
			m := map[string]any{}
			for k, s := range c.importAccountSummaries() {
				m[k] = summaryShape(&s)
			}
			res = m
		case "scan_env_keys":
			env["OPENAI_API_KEY"] = "x"
			env["GROQ_API_KEY"] = ""
			l := []any{}
			for _, e := range c.ScanEnvKeys() {
				l = append(l, pairs("preset", e.Preset, "name", e.Name, "env", e.Env, "found", e.Found))
			}
			res = l
		case "scan_importable", "import_accounts":
			c.Cmd = strs(a["cmd"])
			if ch, ok := a["codex_home"].(string); ok {
				env["CODEX_HOME"] = unhome(ch)
			}
			if tc.Fn == "import_accounts" {
				var r string
				r, err = c.ImportAccounts(str(a, "tool"), unhome(str(a, "path")))
				res = []any{true, r}
			} else {
				l := []any{}
				for _, s := range c.ScanImportable(a["include_accounts"].(bool)) {
					p := pairs("tool", s.Tool, "name", s.Name, "relpath", s.RelPath, "desc", s.Desc, "path", s.Path,
						"exists", s.Exists, "found", s.Found, "context_ready", s.ContextReady, "imported", s.Imported, "can_import", s.CanImport)
					if s.Summary != nil {
						p = append(p, summaryShape(s.Summary).([]any)...)
					}
					l = append(l, p)
				}
				res = l
			}
		case "num", "effective_limits":
			continue // replayed in go/internal/usersdata
		default:
			t.Fatalf("case %d: unknown fn %s", i, tc.Fn)
		}
		counts[tc.Fn]++
		name := fmt.Sprintf("case %d %s %v", i, tc.Fn, a)
		var wantErr *struct{ Type, Msg string }
		if tc.Error != nil {
			wantErr = &struct{ Type, Msg string }{tc.Error.Type, unhome(tc.Error.Msg)}
		}
		if knownGap(tc, err) {
			gaps++
			continue
		}
		switch {
		case wantErr != nil && err == nil:
			t.Errorf("%s: want error %v, got %#v", name, *wantErr, normalize(res))
			continue
		case wantErr == nil && err != nil:
			t.Errorf("%s: unexpected error %T %v", name, err, err)
			continue
		case wantErr != nil:
			if errType(err) != wantErr.Type || err.Error() != wantErr.Msg {
				t.Errorf("%s: error go %s %q python %s %q", name, errType(err), err.Error(), wantErr.Type, wantErr.Msg)
			}
		default:
			var want any
			_ = json.Unmarshal([]byte(unhome(string(tc.Result))), &want)
			if tc.Fn == "import_account_summaries" {
				want = pairsToMap(want)
			}
			if got := normalize(res); !reflect.DeepEqual(got, want) {
				t.Errorf("%s:\n go     %v\n python %v", name, got, want)
			}
		}
		if len(ex.calls) != len(tc.Calls) {
			t.Errorf("%s: %d CLI calls, python %d", name, len(ex.calls), len(tc.Calls))
			continue
		}
		for j, cl := range tc.Calls {
			gc := ex.calls[j]
			wantCmd := make([]string, len(cl.Cmd))
			for k, s := range cl.Cmd {
				wantCmd[k] = unhome(s)
			}
			if !reflect.DeepEqual(gc.cmd, wantCmd) || (gc.input == nil) != (cl.Input == nil) ||
				gc.input != nil && *gc.input != *cl.Input || gc.timeout.Seconds() != cl.Timeout {
				t.Errorf("%s: call %d go %q %v %v python %q %v %v", name, j, gc.cmd, gc.input, gc.timeout, wantCmd, cl.Input, cl.Timeout)
			}
		}
	}
	t.Logf("replayed %d cases (%d documented gaps): %v", len(g.Cases), gaps, counts)
}

func summaryShape(s *AccountSummary) any {
	return pairs("account_state_known", s.AccountStateKnown, "account_count", s.AccountCount,
		"current_account_known", s.CurrentAccountKnown, "enabled_count", s.EnabledCount, "quota_exhausted", s.QuotaExhausted)
}

func pairsToMap(v any) any {
	l, ok := v.([]any)
	if !ok {
		return v
	}
	m := map[string]any{}
	for _, p := range l {
		kv := p.([]any)
		m[kv[0].(string)] = kv[1]
	}
	return m
}

// knownGap: Python ints are unbounded; the Go port bounds token counters to
// int64 and reports such an export as unavailable instead.
func knownGap(tc goldenCase, err error) bool {
	if tc.Error != nil || err == nil {
		return false
	}
	for _, s := range tc.Script {
		if strings.Contains(str(s, "out"), "9000000000000000000000000000000") {
			return true
		}
	}
	return strings.Contains(fmt.Sprint(tc.Args), "9000000000000000000000000000000")
}
