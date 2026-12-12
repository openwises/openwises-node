// Package metering is the instance's own money meter for LLM requests
// (Q34). It sits in the moderation proxy, in front of the native gateway,
// and turns what the upstream reports for every request into dollars from
// one price table, so a seat plan's dollar limits (5h/day/week/month) are
// enforced from numbers the instance owns instead of the native gateway's
// black box.
//
// Rules:
//
//   - Money is integer micro-dollars (1e-6 USD) everywhere; prices are
//     micro-dollars per million tokens. A request's cost is rounded up to
//     the next micro-dollar once, so sub-cent requests are never lost.
//   - What is metered is what the upstream reported: final usage when the
//     response carried it, otherwise (cancelled or cut streams) the last
//     reported counts plus an estimate of output streamed since; such rows
//     are marked estimated.
//   - A request is recorded once under its upstream response id (msg_...,
//     chatcmpl-..., resp_...), so recording the same response again never
//     double counts; a later final record replaces an earlier estimate.
//   - A model without a price is never metered as zero: with a dollar limit
//     in force it is refused before the request is sent.
package metering

import (
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"regexp"
	"sort"
	"strings"
)

// Price is one model's rates in micro-dollars per million tokens.
type Price struct {
	Input        int64 // uncached input
	Output       int64 // output, thinking/reasoning included
	CacheRead    int64
	CacheWrite5m int64
	CacheWrite1h int64

	// Long-context tier: when a request's prompt (uncached input + cache
	// reads + cache writes) exceeds LongAbove tokens, the whole request is
	// charged at the Long* rates instead. LongAbove 0 = no tier.
	LongAbove        int64
	LongInput        int64
	LongOutput       int64
	LongCacheRead    int64
	LongCacheWrite5m int64
	LongCacheWrite1h int64
}

// withLong returns p with the long-context tier l above n prompt tokens.
func (p Price) withLong(n int64, l Price) Price {
	p.LongAbove, p.LongInput, p.LongOutput = n, l.Input, l.Output
	p.LongCacheRead, p.LongCacheWrite5m, p.LongCacheWrite1h = l.CacheRead, l.CacheWrite5m, l.CacheWrite1h
	return p
}

// rates is the flat rate set that applies to u.
func (p Price) rates(u Usage) Price {
	if p.LongAbove > 0 && u.Input+u.CacheRead+u.CacheWrite5m+u.CacheWrite1h > p.LongAbove {
		return Price{Input: p.LongInput, Output: p.LongOutput, CacheRead: p.LongCacheRead,
			CacheWrite5m: p.LongCacheWrite5m, CacheWrite1h: p.LongCacheWrite1h}
	}
	return p
}

// PriceTable maps models to prices: exact names first, then the longest
// matching prefix.
type PriceTable struct {
	exact    map[string]Price
	prefixes []prefixPrice
}

type prefixPrice struct {
	prefix string
	price  Price
}

func usd(dollarsPerMTok float64) int64 { return int64(dollarsPerMTok*1e6 + 0.5) }

// anthropicPrice builds the standard Claude shape: 5-minute cache writes at
// 1.25x input, 1-hour writes at 2x, reads at the given rate.
func anthropicPrice(in, out, read float64) Price {
	return Price{Input: usd(in), Output: usd(out), CacheRead: usd(read),
		CacheWrite5m: usd(in * 1.25), CacheWrite1h: usd(in * 2)}
}

// openAIPrice is the OpenAI shape: no cache-write charge (writes are
// metered at the input rate; OpenAI never reports any), and the long tier
// above 272K prompt tokens at 2x input / cached input and 1.5x output.
func openAIPrice(in, out, read float64) Price {
	return Price{Input: usd(in), Output: usd(out), CacheRead: usd(read), CacheWrite5m: usd(in), CacheWrite1h: usd(in)}.
		withLong(272_000, Price{Input: usd(in * 2), Output: usd(out * 1.5), CacheRead: usd(read * 2),
			CacheWrite5m: usd(in * 2), CacheWrite1h: usd(in * 2)})
}

// DefaultPrices are the built-in defaults (USD per million tokens):
// Anthropic first-party list prices and the OpenAI/Codex models served
// here (official pricing pages, checked 2026-11-11). They are defaults
// only: the sharer sets the real prices in the price file
// (MODPROXY_PRICES), whose entries replace these. Other vendors (DeepSeek,
// ...) have no built-in price, because guessed rates would make limits
// wrong.
func DefaultPrices() *PriceTable {
	t := &PriceTable{exact: map[string]Price{}}
	for _, m := range []struct {
		name          string
		in, out, read float64
	}{
		{"claude-fable-5-2", 8, 40, 0.20},
		{"claude-fable-5-1", 10, 50, 0.25},
		{"claude-mythos-5-1", 10, 50, 0.25},
		{"claude-fable-5", 10, 50, 1},
		{"claude-mythos-5", 10, 50, 1},
		{"claude-opus-5-5", 4, 20, 0.20},
		{"claude-opus-5", 5, 25, 0.50},
		{"claude-opus-4-8", 5, 25, 0.50},
		{"claude-opus-4-7", 5, 25, 0.50},
		{"claude-opus-4-6", 5, 25, 0.50},
		{"claude-opus-4-5", 5, 25, 0.50},
		{"claude-sonnet-5-5", 2, 10, 0.10},
		{"claude-sonnet-5", 2, 10, 0.20},
		{"claude-sonnet-4-6", 3, 15, 0.30},
		{"claude-sonnet-4-5", 3, 15, 0.30},
		{"claude-haiku-5-5", 0.10, 0.50, 0.01},
		{"claude-haiku-4-5", 1, 5, 0.10},
	} {
		t.exact[m.name] = anthropicPrice(m.in, m.out, m.read)
	}
	// Haiku 5.5 long context: above 100K prompt tokens 0.50 / 2.50, cache
	// read 0.05, cache writes 0.625 (5m) / 1 (1h).
	t.exact["claude-haiku-5-5"] = t.exact["claude-haiku-5-5"].withLong(100_000, anthropicPrice(0.50, 2.50, 0.05))
	for _, m := range []struct {
		name          string
		in, out, read float64
	}{
		{"gpt-6-astra", 10, 50, 1},
		{"gpt-6.1-sol", 2, 10, 0.10},
		{"gpt-6.1-terra", 1, 5, 0.05},
		{"gpt-6-sol", 2, 10, 0.20},
		{"gpt-6-luna", 0.10, 0.50, 0.01},
		{"gpt-5.6-sol", 4, 20, 0.40}, // promotional rate until 2026-11-30
		{"gpt-5.6-terra", 2, 12, 0.20},
		{"gpt-5.6-luna", 0.20, 1.20, 0.02},
	} {
		t.exact[m.name] = openAIPrice(m.in, m.out, m.read)
	}
	return t
}

var dateSuffix = regexp.MustCompile(`-20\d{6}$`)

// Normalize is the lookup form of a model name: lower case, no vendor
// prefix ("anthropic/", "openai/", "models/"), no "@..." or "-YYYYMMDD"
// snapshot suffix, no "[1m]" context tag.
func Normalize(model string) string {
	m := strings.ToLower(strings.TrimSpace(model))
	if i := strings.LastIndex(m, "/"); i >= 0 {
		m = m[i+1:]
	}
	if i := strings.Index(m, "@"); i >= 0 {
		m = m[:i]
	}
	m = strings.TrimSuffix(m, "[1m]")
	m = strings.TrimPrefix(m, "anthropic.")
	return dateSuffix.ReplaceAllString(m, "")
}

// Lookup returns the price of model.
func (t *PriceTable) Lookup(model string) (Price, bool) {
	if t == nil {
		return Price{}, false
	}
	m := Normalize(model)
	if m == "" {
		return Price{}, false
	}
	if p, ok := t.exact[m]; ok {
		return p, true
	}
	for _, pp := range t.prefixes {
		if strings.HasPrefix(m, pp.prefix) {
			return pp.price, true
		}
	}
	return Price{}, false
}

// Set adds or replaces an exact model price.
func (t *PriceTable) Set(model string, p Price) { t.exact[Normalize(model)] = p }

// priceFile is the owner's price file: USD per million tokens, decimal
// strings or numbers. "prefixes" match by model-name prefix (longest wins).
//
//	{"models": {"gpt-6.1-sol": {"input": "1.25", "output": "10", "cache_read": "0.125"}},
//	 "prefixes": {"deepseek-": {"input": "0.27", "output": "1.1"}}}
//
// Missing cache rates default to the input rate (never cheaper than real).
// Optional long-context tier: "long_above" (prompt tokens) with
// "long_input" and "long_output" (required with it) and "long_cache_read",
// "long_cache_write_5m", "long_cache_write_1h" (default long_input). A file
// entry replaces the built-in entry whole, tier included.
type priceFile struct {
	Models   map[string]map[string]json.Number `json:"models"`
	Prefixes map[string]map[string]json.Number `json:"prefixes"`
}

var errPriceFile = errors.New("metering: invalid price file")

func micros(n json.Number) (int64, error) {
	r, ok := new(big.Rat).SetString(string(n))
	if !ok || r.Sign() < 0 {
		return 0, errPriceFile
	}
	r.Mul(r, big.NewRat(1_000_000, 1))
	if !r.IsInt() || !r.Num().IsInt64() || r.Num().Int64() > 1e12 {
		return 0, fmt.Errorf("%w: %s (at most 6 decimals, below $1,000,000)", errPriceFile, n)
	}
	return r.Num().Int64(), nil
}

func filePrice(m map[string]json.Number) (Price, error) {
	var p Price
	var err error
	get := func(k string, dst *int64, def *int64) {
		if err != nil {
			return
		}
		v, ok := m[k]
		if !ok {
			if def != nil {
				*dst = *def
				return
			}
			err = fmt.Errorf("%w: %q missing", errPriceFile, k)
			return
		}
		*dst, err = micros(v)
	}
	for k := range m {
		switch k {
		case "input", "output", "cache_read", "cache_write_5m", "cache_write_1h",
			"long_above", "long_input", "long_output", "long_cache_read", "long_cache_write_5m", "long_cache_write_1h":
		default:
			return p, fmt.Errorf("%w: unknown field %q", errPriceFile, k)
		}
	}
	get("input", &p.Input, nil)
	get("output", &p.Output, nil)
	get("cache_read", &p.CacheRead, &p.Input)
	get("cache_write_5m", &p.CacheWrite5m, &p.Input)
	get("cache_write_1h", &p.CacheWrite1h, &p.Input)
	if err != nil {
		return p, err
	}
	if v, ok := m["long_above"]; ok {
		n, e := v.Int64()
		if e != nil || n <= 0 {
			return p, fmt.Errorf("%w: long_above must be a positive whole number of tokens", errPriceFile)
		}
		p.LongAbove = n
		get("long_input", &p.LongInput, nil)
		get("long_output", &p.LongOutput, nil)
		get("long_cache_read", &p.LongCacheRead, &p.LongInput)
		get("long_cache_write_5m", &p.LongCacheWrite5m, &p.LongInput)
		get("long_cache_write_1h", &p.LongCacheWrite1h, &p.LongInput)
		return p, err
	}
	for k := range m {
		if strings.HasPrefix(k, "long_") {
			return p, fmt.Errorf("%w: %q needs long_above", errPriceFile, k)
		}
	}
	return p, nil
}

// LoadPrices reads the owner's price file over the built-in defaults.
func LoadPrices(path string) (*PriceTable, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParsePrices(b)
}

// ParsePrices applies a price file document over the built-in defaults.
func ParsePrices(b []byte) (*PriceTable, error) {
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.UseNumber()
	dec.DisallowUnknownFields()
	var f priceFile
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("%w: %v", errPriceFile, err)
	}
	t := DefaultPrices()
	for name, m := range f.Models {
		p, err := filePrice(m)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		t.Set(name, p)
	}
	for pre, m := range f.Prefixes {
		p, err := filePrice(m)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", pre, err)
		}
		if pre = strings.ToLower(strings.TrimSpace(pre)); pre == "" {
			return nil, fmt.Errorf("%w: empty prefix", errPriceFile)
		}
		t.prefixes = append(t.prefixes, prefixPrice{pre, p})
	}
	sort.Slice(t.prefixes, func(i, j int) bool { return len(t.prefixes[i].prefix) > len(t.prefixes[j].prefix) })
	return t, nil
}

// Cost is the price of u in micro-dollars, rounded up once.
// The long-context tier, when set and exceeded, prices the whole request.
func (p Price) Cost(u Usage) int64 {
	p = p.rates(u)
	sum := new(big.Int)
	for _, c := range [][2]int64{{u.Input, p.Input}, {u.Output, p.Output}, {u.CacheRead, p.CacheRead},
		{u.CacheWrite5m, p.CacheWrite5m}, {u.CacheWrite1h, p.CacheWrite1h}} {
		if c[0] > 0 && c[1] > 0 {
			sum.Add(sum, new(big.Int).Mul(big.NewInt(c[0]), big.NewInt(c[1])))
		}
	}
	m := big.NewInt(1_000_000)
	q, r := new(big.Int).QuoRem(sum, m, new(big.Int))
	if r.Sign() > 0 {
		q.Add(q, big.NewInt(1))
	}
	if !q.IsInt64() {
		return 1<<62 - 1
	}
	return q.Int64()
}
