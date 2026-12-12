package nodeconfig

// Usage rates (「用量单价」, owner 2026-11-11): metering on a node uses the
// SHARER's own price per model, for Claude and Codex/OpenAI alike. The
// owner starts from the official list prices; the default is one line
// 「按官方价计费」. 修改 offers one number (a percentage of the official
// prices) and, folded under 更多设置, per-model rates (input / output per
// million tokens, cache read / write where the model has them). Buyers'
// per-plan dollar limits are unchanged; the rates only decide how fast a
// seat's dollar limit is used up.
//
// The node receives the effective table as its moderation-proxy price
// file (MODPROXY_PRICES: USD per million tokens as decimal strings,
// "models" exact names, "prefixes" by longest prefix).

import (
	"encoding/json"
	"math/big"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Rate is one model's prices in micro-dollars per million tokens.
type Rate struct {
	Input        int64 `json:"input"`
	Output       int64 `json:"output"`
	CacheRead    int64 `json:"cache_read,omitempty"`
	CacheWrite5m int64 `json:"cache_write_5m,omitempty"`
	CacheWrite1h int64 `json:"cache_write_1h,omitempty"`

	// Long-context tier (as internal/metering Price): above LongAbove
	// prompt tokens the whole request is charged at the Long* rates.
	// LongAbove 0 = no tier.
	LongAbove        int64 `json:"long_above,omitempty"`
	LongInput        int64 `json:"long_input,omitempty"`
	LongOutput       int64 `json:"long_output,omitempty"`
	LongCacheRead    int64 `json:"long_cache_read,omitempty"`
	LongCacheWrite5m int64 `json:"long_cache_write_5m,omitempty"`
	LongCacheWrite1h int64 `json:"long_cache_write_1h,omitempty"`
}

// OfficialModel is one official rate (HasRead / HasWrite: the model has
// cache read / write prices at all).
type OfficialModel struct {
	Name     string
	Prefix   bool
	Rate     Rate
	HasRead  bool
	HasWrite bool
}

// RateTable is the official list (exact models first, in display order).
type RateTable struct {
	Models []OfficialModel
}

func usd(d float64) int64 { return int64(d*1e6 + 0.5) }

func claude(name string, in, out, read float64) OfficialModel {
	return OfficialModel{Name: name, HasRead: true, HasWrite: true,
		Rate: Rate{Input: usd(in), Output: usd(out), CacheRead: usd(read), CacheWrite5m: usd(in * 1.25), CacheWrite1h: usd(in * 2)}}
}

// withLong adds the long-context tier l above n prompt tokens.
func (m OfficialModel) withLong(n int64, l Rate) OfficialModel {
	m.Rate.LongAbove, m.Rate.LongInput, m.Rate.LongOutput = n, l.Input, l.Output
	m.Rate.LongCacheRead, m.Rate.LongCacheWrite5m, m.Rate.LongCacheWrite1h = l.CacheRead, l.CacheWrite5m, l.CacheWrite1h
	return m
}

// openAI is the OpenAI / Codex shape (internal/metering openAIPrice): no
// cache-write charge (the node meters writes at the input rate, the
// default for a file entry without cache_write_*), and the long tier
// above 272K prompt tokens at 2x input / cached input and 1.5x output.
func openAI(name string, in, out, read float64) OfficialModel {
	return OfficialModel{Name: name, HasRead: true,
		Rate: Rate{Input: usd(in), Output: usd(out), CacheRead: usd(read), CacheWrite5m: usd(in), CacheWrite1h: usd(in)}}.
		withLong(272_000, Rate{Input: usd(in * 2), Output: usd(out * 1.5), CacheRead: usd(read * 2), CacheWrite5m: usd(in * 2), CacheWrite1h: usd(in * 2)})
}

// BuiltinRates are the official list prices the node's moderation proxy
// also has built in (internal/metering DefaultPrices of the instance,
// checked 2026-11-11): Anthropic and the OpenAI / Codex models, long-
// context tiers included. The official price file
// (OPENWISES_OFFICIAL_PRICES, LoadOfficial) is optional: its entries
// replace or extend this list (e.g. other vendors, new prices).
func BuiltinRates() *RateTable {
	return &RateTable{Models: []OfficialModel{
		claude("claude-fable-5-2", 8, 40, 0.20),
		claude("claude-fable-5-1", 10, 50, 0.25),
		claude("claude-mythos-5-1", 10, 50, 0.25),
		claude("claude-fable-5", 10, 50, 1),
		claude("claude-mythos-5", 10, 50, 1),
		claude("claude-opus-5-5", 4, 20, 0.20),
		claude("claude-opus-5", 5, 25, 0.50),
		claude("claude-opus-4-8", 5, 25, 0.50),
		claude("claude-opus-4-7", 5, 25, 0.50),
		claude("claude-opus-4-6", 5, 25, 0.50),
		claude("claude-opus-4-5", 5, 25, 0.50),
		claude("claude-sonnet-5-5", 2, 10, 0.10),
		claude("claude-sonnet-5", 2, 10, 0.20),
		claude("claude-sonnet-4-6", 3, 15, 0.30),
		claude("claude-sonnet-4-5", 3, 15, 0.30),
		// Haiku 5.5 long context: above 100K prompt tokens 0.50 / 2.50,
		// cache read 0.05, cache writes 0.625 (5m) / 1 (1h).
		claude("claude-haiku-5-5", 0.10, 0.50, 0.01).withLong(100_000, claude("", 0.50, 2.50, 0.05).Rate),
		claude("claude-haiku-4-5", 1, 5, 0.10),
		openAI("gpt-6-astra", 10, 50, 1),
		openAI("gpt-6.1-sol", 2, 10, 0.10),
		openAI("gpt-6.1-terra", 1, 5, 0.05),
		openAI("gpt-6-sol", 2, 10, 0.20),
		openAI("gpt-6-luna", 0.10, 0.50, 0.01),
		openAI("gpt-5.6-sol", 4, 20, 0.40), // promotional rate until 2026-11-30
		openAI("gpt-5.6-terra", 2, 12, 0.20),
		openAI("gpt-5.6-luna", 0.20, 1.20, 0.02),
	}}
}

// MaxModels bounds the official table sent to a node.
const MaxModels = 60

// micros parses a decimal USD amount (<= 6 decimals, < 1,000,000).
func micros(s string) (int64, bool) {
	s = strings.TrimSpace(s)
	if s == "" || strings.ContainsAny(s, "eE+-_") {
		return 0, false
	}
	r, ok := new(big.Rat).SetString(s)
	if !ok || r.Sign() < 0 {
		return 0, false
	}
	r.Mul(r, big.NewRat(1_000_000, 1))
	if !r.IsInt() || !r.Num().IsInt64() || r.Num().Int64() >= 1_000_000_000_000 {
		return 0, false
	}
	return r.Num().Int64(), true
}

// ParseRate parses an owner-entered rate ("" = not given, ok).
func ParseRate(s string) (int64, bool, error) {
	if strings.TrimSpace(s) == "" {
		return 0, false, nil
	}
	v, ok := micros(s)
	if !ok {
		return 0, false, ErrRate
	}
	return v, true, nil
}

// Dollars renders micro-dollars as a short decimal ("3", "0.3", "1.25").
func Dollars(m int64) string {
	whole := strconv.FormatInt(m/1_000_000, 10)
	frac := strconv.FormatInt(m%1_000_000+1_000_000, 10)[1:]
	frac = strings.TrimRight(frac, "0")
	if frac == "" {
		return whole
	}
	return whole + "." + frac
}

// LoadOfficial reads an official price file (MODPROXY_PRICES format)
// over the built-in Claude list: listed models replace or extend it.
func LoadOfficial(path string) (*RateTable, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParseOfficial(b)
}

// ParseOfficial is LoadOfficial over bytes.
func ParseOfficial(b []byte) (*RateTable, error) {
	var f struct {
		Models   map[string]map[string]json.Number `json:"models"`
		Prefixes map[string]map[string]json.Number `json:"prefixes"`
	}
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.UseNumber()
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return nil, ErrRate
	}
	t := BuiltinRates()
	idx := map[string]int{}
	for i, m := range t.Models {
		idx[m.Name] = i
	}
	add := func(name string, prefix bool, m map[string]json.Number) error {
		name = strings.ToLower(strings.TrimSpace(name))
		if name == "" || len(name) > 100 {
			return ErrRate
		}
		om := OfficialModel{Name: name, Prefix: prefix}
		get := func(k string) (int64, bool, error) {
			v, ok := m[k]
			if !ok {
				return 0, false, nil
			}
			x, good := micros(string(v))
			if !good {
				return 0, false, ErrRate
			}
			return x, true, nil
		}
		for k := range m {
			switch k {
			case "input", "output", "cache_read", "cache_write_5m", "cache_write_1h",
				"long_above", "long_input", "long_output", "long_cache_read", "long_cache_write_5m", "long_cache_write_1h":
			default:
				return ErrRate
			}
		}
		var ok bool
		var err error
		if om.Rate.Input, ok, err = get("input"); err != nil || !ok {
			return ErrRate
		}
		if om.Rate.Output, ok, err = get("output"); err != nil || !ok {
			return ErrRate
		}
		if om.Rate.CacheRead, om.HasRead, err = get("cache_read"); err != nil {
			return err
		}
		var has1h bool
		if om.Rate.CacheWrite5m, om.HasWrite, err = get("cache_write_5m"); err != nil {
			return err
		}
		if om.Rate.CacheWrite1h, has1h, err = get("cache_write_1h"); err != nil {
			return err
		}
		if has1h && !om.HasWrite {
			om.HasWrite, om.Rate.CacheWrite5m = true, om.Rate.CacheWrite1h
		} else if om.HasWrite && !has1h {
			om.Rate.CacheWrite1h = om.Rate.CacheWrite5m
		}
		// Missing cache rates are charged at the input rate on the node.
		if !om.HasRead {
			om.Rate.CacheRead = om.Rate.Input
		}
		if !om.HasWrite {
			om.Rate.CacheWrite5m, om.Rate.CacheWrite1h = om.Rate.Input, om.Rate.Input
		}
		if v, ok := m["long_above"]; ok {
			n, e := v.Int64()
			if e != nil || n <= 0 {
				return ErrRate
			}
			om.Rate.LongAbove = n
			var gotIn, gotOut bool
			if om.Rate.LongInput, gotIn, err = get("long_input"); err != nil || !gotIn {
				return ErrRate
			}
			if om.Rate.LongOutput, gotOut, err = get("long_output"); err != nil || !gotOut {
				return ErrRate
			}
			for _, f := range []struct {
				k   string
				dst *int64
			}{{"long_cache_read", &om.Rate.LongCacheRead}, {"long_cache_write_5m", &om.Rate.LongCacheWrite5m}, {"long_cache_write_1h", &om.Rate.LongCacheWrite1h}} {
				v, given, e := get(f.k)
				if e != nil {
					return e
				}
				if !given {
					v = om.Rate.LongInput
				}
				*f.dst = v
			}
		} else {
			for k := range m {
				if strings.HasPrefix(k, "long_") {
					return ErrRate
				}
			}
		}
		key := name
		if prefix {
			key = "prefix:" + name
		}
		if i, ok := idx[key]; ok {
			t.Models[i] = om
			return nil
		}
		idx[key] = len(t.Models)
		t.Models = append(t.Models, om)
		return nil
	}
	for _, name := range sortedNames(f.Models) {
		if err := add(name, false, f.Models[name]); err != nil {
			return nil, err
		}
	}
	for _, name := range sortedNames(f.Prefixes) {
		if err := add(name, true, f.Prefixes[name]); err != nil {
			return nil, err
		}
	}
	if len(t.Models) > MaxModels {
		return nil, ErrRate
	}
	return t, nil
}

func sortedNames[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Find returns the official exact model by name.
func (t *RateTable) Find(name string) (OfficialModel, bool) {
	for _, m := range t.Models {
		if !m.Prefix && m.Name == name {
			return m, true
		}
	}
	return OfficialModel{}, false
}

// OwnerRates is the owner's setting: a percentage of the official rates
// and per-model rates (exact official models only).
type OwnerRates struct {
	Percent int64           `json:"percent"`
	Models  map[string]Rate `json:"models,omitempty"`
}

// Official reports whether r means "official rates".
func (r *OwnerRates) Official() bool {
	return r == nil || ((r.Percent == 0 || r.Percent == 100) && len(r.Models) == 0)
}

// Pct is the percentage in force (100 when unset).
func (r *OwnerRates) Pct() int64 {
	if r == nil || r.Percent == 0 {
		return 100
	}
	return r.Percent
}

// Validate checks the bounds.
func (r *OwnerRates) Validate() error {
	if r.Percent != 0 && (r.Percent < 10 || r.Percent > 1000) {
		return ErrPercent
	}
	if len(r.Models) > MaxModels {
		return ErrRate
	}
	for name, x := range r.Models {
		if name == "" || len(name) > 100 || x.Input < 0 || x.Output < 0 || x.CacheRead < 0 || x.CacheWrite5m < 0 || x.CacheWrite1h < 0 {
			return ErrRate
		}
	}
	return nil
}

func parseOwnerRates(raw string) *OwnerRates {
	r := &OwnerRates{}
	if raw == "" || json.Unmarshal([]byte(raw), r) != nil || r.Validate() != nil {
		return &OwnerRates{}
	}
	return r
}

func scale(v, pct int64) int64 {
	if pct == 100 {
		return v
	}
	return (v*pct + 50) / 100
}

// Effective is the rate of official model m under r.
func (r *OwnerRates) Effective(m OfficialModel) Rate {
	if r != nil && !m.Prefix {
		if x, ok := r.Models[m.Name]; ok {
			return x
		}
	}
	pct := r.Pct()
	x := Rate{Input: scale(m.Rate.Input, pct), Output: scale(m.Rate.Output, pct), CacheRead: scale(m.Rate.CacheRead, pct),
		CacheWrite5m: scale(m.Rate.CacheWrite5m, pct), CacheWrite1h: scale(m.Rate.CacheWrite1h, pct)}
	if m.Rate.LongAbove > 0 {
		x.LongAbove = m.Rate.LongAbove
		x.LongInput, x.LongOutput, x.LongCacheRead = scale(m.Rate.LongInput, pct), scale(m.Rate.LongOutput, pct), scale(m.Rate.LongCacheRead, pct)
		x.LongCacheWrite5m, x.LongCacheWrite1h = scale(m.Rate.LongCacheWrite5m, pct), scale(m.Rate.LongCacheWrite1h, pct)
	}
	return x
}

// File is the node's price file document under r.
func (r *OwnerRates) File(t *RateTable) map[string]any {
	models, prefixes := map[string]any{}, map[string]any{}
	for _, m := range t.Models {
		x := r.Effective(m)
		e := map[string]any{"input": Dollars(x.Input), "output": Dollars(x.Output)}
		if m.HasRead {
			e["cache_read"] = Dollars(x.CacheRead)
		}
		if m.HasWrite {
			e["cache_write_5m"] = Dollars(x.CacheWrite5m)
			e["cache_write_1h"] = Dollars(x.CacheWrite1h)
		}
		// A price file entry replaces the node's built-in entry whole, so
		// the long-context tier must travel with it.
		if x.LongAbove > 0 {
			e["long_above"] = strconv.FormatInt(x.LongAbove, 10) // decimal string like every rate
			e["long_input"] = Dollars(x.LongInput)
			e["long_output"] = Dollars(x.LongOutput)
			if m.HasRead {
				e["long_cache_read"] = Dollars(x.LongCacheRead)
			}
			if m.HasWrite {
				e["long_cache_write_5m"] = Dollars(x.LongCacheWrite5m)
				e["long_cache_write_1h"] = Dollars(x.LongCacheWrite1h)
			}
		}
		if m.Prefix {
			prefixes[m.Name] = e
		} else {
			models[m.Name] = e
		}
	}
	return map[string]any{"models": models, "prefixes": prefixes}
}

// Summary is the one-line state: "" = official, else the percentage
// (when not 100) and the number of models with their own rates.
func (r *OwnerRates) Summary(lang string) string {
	if r.Official() {
		if lang == "en" {
			return "Billed at official prices"
		}
		return "按官方价计费"
	}
	parts := []string{}
	if p := r.Pct(); p != 100 {
		if lang == "en" {
			parts = append(parts, "Billed at "+strconv.FormatInt(p, 10)+"% of official prices")
		} else {
			parts = append(parts, "按官方价的 "+strconv.FormatInt(p, 10)+"% 计费")
		}
	}
	if n := len(r.Models); n > 0 {
		if lang == "en" {
			s := " models have their own rates"
			if n == 1 {
				s = " model has its own rates"
			}
			parts = append(parts, strconv.Itoa(n)+s)
		} else {
			parts = append(parts, strconv.Itoa(n)+" 个模型单独定价")
		}
	}
	if lang == "en" {
		return strings.Join(parts, "; ")
	}
	return strings.Join(parts, "；")
}

// OverrideFromForm builds the owner rate of official model m from the
// entered values (input, output, cache read, cache write); empty fields
// keep the effective value under pct. ok=false when the result equals
// the percentage rate (no override needed).
func OverrideFromForm(m OfficialModel, pct int64, in, out, read, write string) (Rate, bool, error) {
	base := (&OwnerRates{Percent: pct}).Effective(m)
	x := base
	set := func(dst *int64, s string) error {
		v, given, err := ParseRate(s)
		if err != nil {
			return err
		}
		if given {
			*dst = v
		}
		return nil
	}
	if err := set(&x.Input, in); err != nil {
		return Rate{}, false, err
	}
	if err := set(&x.Output, out); err != nil {
		return Rate{}, false, err
	}
	if m.HasRead {
		if err := set(&x.CacheRead, read); err != nil {
			return Rate{}, false, err
		}
	}
	if m.HasWrite {
		if err := set(&x.CacheWrite5m, write); err != nil {
			return Rate{}, false, err
		}
		// The 1-hour write keeps the official ratio to the 5-minute one.
		if x.CacheWrite5m != base.CacheWrite5m {
			if m.Rate.CacheWrite5m > 0 {
				x.CacheWrite1h = (x.CacheWrite5m*m.Rate.CacheWrite1h + m.Rate.CacheWrite5m/2) / m.Rate.CacheWrite5m
			} else {
				x.CacheWrite1h = x.CacheWrite5m
			}
		}
	}
	// The long-context tier keeps the official ratios to the base rates.
	if m.Rate.LongAbove > 0 {
		ratio := func(v, num, den int64) int64 {
			if den <= 0 {
				return num
			}
			return (v*num + den/2) / den
		}
		x.LongInput = ratio(x.Input, m.Rate.LongInput, m.Rate.Input)
		x.LongOutput = ratio(x.Output, m.Rate.LongOutput, m.Rate.Output)
		x.LongCacheRead = ratio(x.CacheRead, m.Rate.LongCacheRead, m.Rate.CacheRead)
		x.LongCacheWrite5m = ratio(x.CacheWrite5m, m.Rate.LongCacheWrite5m, m.Rate.CacheWrite5m)
		x.LongCacheWrite1h = ratio(x.CacheWrite1h, m.Rate.LongCacheWrite1h, m.Rate.CacheWrite1h)
		if x.Input == base.Input && x.Output == base.Output && x.CacheRead == base.CacheRead && x.CacheWrite5m == base.CacheWrite5m {
			x = base
		}
	}
	return x, x != base, nil
}

// OfficialFromFile returns an Official func reading path (re-read when
// its modification time changes); "" or an unreadable / invalid file
// gives the built-in list.
func OfficialFromFile(path string) func() *RateTable {
	var mu sync.Mutex
	var cached *RateTable
	var stamp time.Time
	return func() *RateTable {
		if path == "" {
			return nil
		}
		st, err := os.Stat(path)
		if err != nil {
			return nil
		}
		mu.Lock()
		defer mu.Unlock()
		if cached != nil && st.ModTime().Equal(stamp) {
			return cached
		}
		t, err := LoadOfficial(path)
		if err != nil {
			return nil
		}
		cached, stamp = t, st.ModTime()
		return cached
	}
}
