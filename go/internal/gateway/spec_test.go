package gateway

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"testing"
	"time"
)

// spec.json records every top-level gateway call made by the ORIGINAL Python
// spec tests (tests/test_quota_safety.py, test_gateway_*.py,
// test_upstream_import.py) with the CLI output each test scripted. Each record
// is replayed here; argv/stdin, stubbed native reads, results and errors must
// match exactly.

type specRecord struct {
	Test   string          `json:"test"`
	Fn     string          `json:"fn"`
	Args   []any           `json:"args"`
	Kwargs map[string]any  `json:"kwargs"`
	Result json.RawMessage `json:"result"`
	Error  []string        `json:"error"`
	Run    []struct {
		Args   []string `json:"args"`
		Stdin  *string  `json:"stdin"`
		Out    *string  `json:"out"`
		NonStr bool     `json:"nonstr"`
		Error  []string `json:"error"`
	} `json:"run"`
	Stubs map[string][]struct {
		Out    json.RawMessage `json:"out"`
		NonStr bool            `json:"nonstr"`
		Error  []string        `json:"error"`
	} `json:"stubs"`
}

type replayRun struct {
	rec   *specRecord
	i     int
	fails []string
}

func (r *replayRun) Exec(cmd []string, stdin *string, _ time.Duration) (Result, error) {
	if r.i >= len(r.rec.Run) {
		r.fails = append(r.fails, fmt.Sprintf("extra CLI call %q", cmd))
		return Result{}, errors.New("extra call")
	}
	want := r.rec.Run[r.i]
	r.i++
	if !reflect.DeepEqual(cmd[1:], want.Args) || (stdin == nil) != (want.Stdin == nil) || stdin != nil && *stdin != *want.Stdin {
		r.fails = append(r.fails, fmt.Sprintf("CLI call %d go %q python %q", r.i, cmd[1:], want.Args))
	}
	if want.Error != nil {
		// Python tests raise GatewayError (or a Mock side effect) from run().
		return Result{Code: 1, Stderr: want.Error[1]}, nil
	}
	if want.Out == nil {
		return Result{}, nil
	}
	return Result{Stdout: *want.Out}, nil
}

// pyDecode undoes the generator's tagged encoding into Go values.
type undecodable struct{ why string }

func decodeLU(m map[string]any) LimitUsage {
	u := LimitUsage{}
	n := func(k string) int64 {
		f, ok := m[k].(float64)
		if !ok || f != float64(int64(f)) {
			panic(undecodable{"lu." + k})
		}
		return int64(f)
	}
	fl := func(k string) float64 {
		switch x := m[k].(type) {
		case float64:
			return x
		case map[string]any:
			f, _ := PyFloat(x["$float"].(string))
			return f
		}
		panic(undecodable{"lu." + k})
	}
	s := func(k string) string {
		v, ok := m[k].(string)
		if !ok {
			panic(undecodable{"lu." + k})
		}
		return v
	}
	if _, isBool := m["tokens_used"].(bool); isBool {
		panic(undecodable{"bool tokens"})
	}
	u.TokensUsed = n("tokens_used")
	if m["tokens_cap"] != nil {
		v := n("tokens_cap")
		u.TokensCap = &v
	}
	u.CostUsed = fl("cost_used")
	if m["cost_cap"] != nil {
		v := fl("cost_cap")
		u.CostCap = &v
	}
	sp, ok := m["spent"].(bool)
	if !ok {
		panic(undecodable{"spent"})
	}
	u.Spent = sp
	u.Window, u.Period, u.PeriodCode = s("window"), s("period"), s("period_code")
	return u
}

func decodeLUs(raw json.RawMessage) []LimitUsage {
	var v any
	_ = json.Unmarshal(raw, &v)
	l, ok := v.([]any)
	if !ok {
		panic(undecodable{"usage not a list"})
	}
	out := []LimitUsage{}
	for _, x := range l {
		m, ok := x.(map[string]any)
		if !ok || m["$lu"] == nil {
			panic(undecodable{"not a LimitUsage"})
		}
		out = append(out, decodeLU(m["$lu"].(map[string]any)))
	}
	return out
}

func decodeLimit(v any) Limit {
	l := v.(map[string]any)["$limit"].([]any)
	return Limit{l[0].(string), amountArg(l[1]), amountArg(l[2])}
}

// encode Go results in the generator's tagged form.
func encLU(u LimitUsage) any { return map[string]any{"$lu": luShape(u)} }

func encKey(k KeyRow) any {
	return map[string]any{"$key": keyShape(k)}
}

func dict(kv ...any) any { return map[string]any{"$dict": pairs(kv...)} }

func encLog(r LogRow) any {
	return dict("time", r.Time, "key_name", r.KeyName, "requested_model", r.RequestedModel,
		"served_model", r.ServedModel, "input_tokens", r.InputTokens, "output_tokens", r.OutputTokens,
		"cache_write_tokens", r.CacheWriteTokens, "cache_read_tokens", r.CacheReadTokens,
		"reasoning_tokens", r.ReasoningTokens, "total_tokens", r.TotalTokens, "cost_usd", pyFloatVal(r.CostUSD),
		"cost_known", r.CostKnown, "status", r.Status, "provider_account", r.ProviderAccount, "duration_ms", r.DurationMS)
}

func arg(r *specRecord, i int, kw string, def any) any {
	if i < len(r.Args) {
		return r.Args[i]
	}
	if d, ok := r.Kwargs["$dict"].([]any); ok {
		for _, p := range d {
			kv := p.([]any)
			if kv[0] == kw {
				return kv[1]
			}
		}
	}
	return def
}

func toAmount(v any) *Amount {
	switch x := v.(type) {
	case nil:
		return nil
	case float64:
		if x == float64(int64(x)) {
			return Int(int64(x))
		}
		return Float(x)
	case string:
		return Str(x)
	}
	panic(undecodable{"amount"})
}

func pyArg(v any) any {
	switch x := v.(type) {
	case float64:
		if x == float64(int64(x)) {
			return int64(x)
		}
		return x
	case map[string]any:
		if f, ok := x["$float"].(string); ok {
			g, _ := PyFloat(f)
			return g
		}
	}
	return v
}

func TestSpecReplay(t *testing.T) {
	var spec struct {
		Exit    int          `json:"pytest_exit"`
		Today   string       `json:"today"`
		Records []specRecord `json:"records"`
	}
	loadGolden(t, "spec.json", &spec)
	if spec.Exit != 0 {
		t.Fatalf("python spec run exited %d", spec.Exit)
	}
	replayed, skipped := 0, map[string]int{}
	tests := map[string]bool{}
	for i := range spec.Records {
		r := &spec.Records[i]
		name := fmt.Sprintf("%s [%s #%d]", r.Test, r.Fn, i)
		func() {
			defer func() {
				if p := recover(); p != nil {
					u, ok := p.(undecodable)
					if !ok {
						panic(p)
					}
					skipped[u.why]++
				}
			}()
			ex := &replayRun{rec: r}
			c := &Client{Cmd: []string{"openwises-gateway"}, Timeout: 20 * time.Second, Exec: ex,
				Today: func() time.Time { d, _ := time.Parse("2006-01-02", spec.Today); return d }}
			for n, calls := range r.Stubs {
				calls := calls
				for _, cl := range calls {
					if cl.NonStr {
						panic(undecodable{"stub returned a non-native value"})
					}
				}
				idx := 0
				next := func() (json.RawMessage, error) {
					if idx >= len(calls) {
						t.Errorf("%s: extra stub %s call", name, n)
						return nil, errors.New("extra")
					}
					cl := calls[idx]
					idx++
					if cl.Error != nil {
						if cl.Error[0] == "GatewayError" {
							return nil, &Error{Msg: cl.Error[1]}
						}
						return nil, &ValueError{Msg: cl.Error[1]}
					}
					return cl.Out, nil
				}
				switch n {
				case "usage":
					c.usageHook = func(string, bool) ([]LimitUsage, error) {
						out, err := next()
						if err != nil {
							return nil, err
						}
						return decodeLUs(out), nil
					}
				case "list_keys":
					c.listKeysHook = func() ([]KeyRow, error) {
						out, err := next()
						if err != nil {
							return nil, err
						}
						var v []map[string]map[string]any
						if json.Unmarshal(out, &v) != nil {
							panic(undecodable{"list_keys stub"})
						}
						rows := []KeyRow{}
						for _, k := range v {
							kk := k["$key"]
							if kk == nil {
								panic(undecodable{"list_keys stub row"})
							}
							rows = append(rows, KeyRow{ID: kk["id"].(string), Name: kk["name"].(string), State: kk["state"].(string)})
						}
						return rows, nil
					}
				}
			}
			var res any
			var err error
			switch r.Fn {
			case "set_limits":
				var ls []Limit
				for _, x := range r.Args[1].([]any) {
					ls = append(ls, decodeLimit(x))
				}
				err = c.SetLimits(r.Args[0].(string), ls)
			case "usage":
				strict, _ := arg(r, 1, "strict", false).(bool)
				var us []LimitUsage
				us, err = c.Usage(r.Args[0].(string), strict)
				l := []any{}
				for _, u := range us {
					l = append(l, encLU(u))
				}
				res = l
			case "list_keys":
				var ks []KeyRow
				ks, err = c.ListKeys()
				l := []any{}
				for _, k := range ks {
					l = append(l, encKey(k))
				}
				res = l
			case "add_key":
				sec, _ := arg(r, 1, "secret", "").(string)
				var id string
				id, sec, err = c.AddKey(r.Args[0].(string), sec)
				res = []any{id, sec}
			case "providers_status":
				l := []any{}
				for _, p := range c.ProvidersStatus() {
					l = append(l, dict("id", p.ID, "name", p.Name, "type", p.Type, "models", p.Models,
						"raw", map[string]any{"$dict": rowShape(p.Raw)}))
				}
				res = l
			case "_table":
				l := []any{}
				for _, row := range Table(r.Args[0].(string)) {
					l = append(l, map[string]any{"$dict": rowShape(row)})
				}
				res = l
			case "key_usage_all":
				var ks []KeyUsage
				ks, err = c.KeyUsageAll()
				l := []any{}
				for _, k := range ks {
					ws := []any{}
					for _, w := range k.Windows {
						ws = append(ws, encLU(w))
					}
					l = append(l, map[string]any{"$ku": map[string]any{"name": k.Name, "id": k.ID, "state": k.State,
						"tokens_used": k.TokensUsed, "tokens_cap": optInt(k.TokensCap), "cost_used": pyFloatVal(k.CostUsed),
						"cost_cap": optFloat(k.CostCap), "period": k.Period, "period_code": k.PeriodCode, "window": k.Window,
						"measurement_state": k.MeasurementState, "windows": ws}})
				}
				res = l
			case "usage_summary":
				p, _ := arg(r, 0, "period", "today").(string)
				var s UsageSummary
				s, err = c.UsageSummaryFor(p)
				res = map[string]any{"$summary": map[string]any{"requests": s.Requests, "tokens": s.Tokens,
					"cost": pyFloatVal(s.Cost), "unknown_cost_requests": s.UnknownCostRequests, "available": s.Available}}
			case "usage_daily":
				d, _ := arg(r, 0, "days", 7.0).(float64)
				var du DailyUsage
				du, err = c.UsageDaily(int(d))
				rows := []any{}
				for _, x := range du.Rows {
					rows = append(rows, []any{x.Date, x.Requests, x.Tokens, pyFloatVal(x.Cost)})
				}
				unk := []any{}
				for _, x := range du.Rows {
					unk = append(unk, []any{x.Date, du.UnknownCostByDay[x.Date]})
				}
				res = map[string]any{"$daily": map[string]any{"rows": rows, "unknown": map[string]any{"$dict": unk}}}
			case "request_logs":
				acct, _ := arg(r, 1, "account", "").(string)
				var rows []LogRow
				rows, err = c.RequestLogs(toAmount(arg(r, 0, "days", 7.0)), acct)
				l := []any{}
				for _, x := range rows {
					l = append(l, encLog(x))
				}
				res = l
			case "_normalize_log_row":
				m := r.Args[0].(map[string]any)["$dict"].([]any)
				vals := map[string]any{}
				for _, p := range m {
					kv := p.([]any)
					vals[kv[0].(string)] = pyArg(kv[1])
				}
				var row LogRow
				row, err = NormalizeLogRecord(func(k string) any { return vals[k] })
				res = encLog(row)
			case "_import_receipt":
				if v := ImportReceipt(r.Args[0].(string), r.Args[1].(string)); v != "" {
					res = v
				}
			case "_import_account_summaries":
				m := map[string]any{}
				for k, s := range c.importAccountSummaries() {
					m[k] = summaryShape(&s)
				}
				res = m
			default:
				t.Fatalf("%s: unhandled fn", name)
			}
			tests[r.Test] = true
			replayed++
			for _, f := range ex.fails {
				t.Errorf("%s: %s", name, f)
			}
			if ex.i != len(r.Run) {
				t.Errorf("%s: %d CLI calls, python %d", name, ex.i, len(r.Run))
			}
			if r.Error != nil {
				if err == nil {
					t.Errorf("%s: want %v, got %v", name, r.Error, normalize(res))
				} else if errType(err) != r.Error[0] || err.Error() != r.Error[1] {
					t.Errorf("%s: error go %s %q python %v", name, errType(err), err, r.Error)
				}
				return
			}
			if err != nil {
				t.Errorf("%s: unexpected error %v", name, err)
				return
			}
			var want any
			_ = json.Unmarshal(r.Result, &want)
			if r.Fn == "_import_account_summaries" {
				want = dictToMap(want)
			}
			if got := normalize(res); !reflect.DeepEqual(got, want) {
				t.Errorf("%s:\n go     %v\n python %v", name, got, want)
			}
		}()
	}
	t.Logf("replayed %d records from %d python tests; skipped (not representable in typed Go) %v", replayed, len(tests), skipped)
	if replayed < 350 {
		t.Fatalf("too few spec records replayed: %d", replayed)
	}
}

func dictToMap(v any) any {
	m, ok := v.(map[string]any)
	if !ok {
		return v
	}
	out := map[string]any{}
	for _, p := range m["$dict"].([]any) {
		kv := p.([]any)
		inner := kv[1].(map[string]any)["$dict"]
		out[kv[0].(string)] = inner
	}
	return out
}
