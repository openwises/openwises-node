// Package familylimits works out per-seat allowances per AI family
// (Claude, Codex) for each plan of a node (owner 2026-11-11, marketplace
// phase 2): every plan has its own limit per AI family for a 5-hour and a
// weekly window, aligned to the upstream subscription windows, and a
// rolling 30-day window (owner 2026-11-13: 5 h, week and 30 days, each
// enforced in one place, the moderation proxy's meter).
//
// Default (automatic): a seat's allowance for a family is that family's
// upstream capacity on the node (the Claude / Codex subscription accounts
// counted by internal/upstreamseats) divided by the seats sold for that
// family (active users on plans that include the family). The sharer can
// override any family/window of a plan on the main site; the instance web
// stores that in market_plans.limits.
//
// The result is the moderation proxy's limits file (MODPROXY_LIMITS):
//
//	{"schema_version":1,"plans":{"<plan id>":{"claude":{"h5":"5","week":"50","d30":"214.285714"},
//	  "codex":{"h5":"2.5","week":"25"}}}}
//
// The 30-day amount defaults to the weekly capacity × 30/7.
//
// Amounts are USD per seat as decimal strings (at most 6 decimals). A plan
// or family that is absent has no family limit (the plan's own dollar
// limits still apply).
package familylimits

import (
	"encoding/json"
	"errors"
	"math/big"
	"sort"
	"strconv"
	"strings"

	"openwises/platform/internal/upstreamseats"
)

// Families.
const (
	Claude = "claude"
	Codex  = "codex"
)

// Families in display order.
var Families = []string{Claude, Codex}

// Windows. H5 and Week are blocks that start at the first request after
// the previous block ended; D30 is a rolling 30 days.
const (
	H5   = "h5"
	Week = "week"
	D30  = "d30"
)

// Windows in display order.
var Windows = []string{H5, Week, D30}

func knownWindow(w string) bool { return w == H5 || w == Week || w == D30 }

// FamilyName is the display name of a family.
func FamilyName(f string) string {
	switch f {
	case Claude:
		return "Claude"
	case Codex:
		return "Codex"
	}
	return f
}

// FamilyOf maps a model name to its family ("" = none): claude* models
// are Claude; OpenAI models (gpt*, codex*, o1/o3/o4…, openai/…) are Codex.
func FamilyOf(model string) string {
	m := strings.ToLower(strings.TrimSpace(model))
	if strings.HasPrefix(m, "openai/") {
		return Codex
	}
	if i := strings.LastIndex(m, "/"); i >= 0 {
		m = m[i+1:]
	}
	m = strings.TrimPrefix(m, "anthropic.")
	switch {
	case strings.HasPrefix(m, "claude"):
		return Claude
	case strings.HasPrefix(m, "gpt"), strings.HasPrefix(m, "codex"), strings.Contains(m, "-codex"), strings.HasPrefix(m, "chatgpt"):
		return Codex
	case len(m) >= 2 && m[0] == 'o' && m[1] >= '1' && m[1] <= '9':
		return Codex
	}
	return ""
}

// PlanFamilies are the families a plan's model patterns allow (models ""
// = every model = every family). A pattern names a family when it is
// that family's model or vendor ("claude*", "gpt-*", "openai/*", "*").
func PlanFamilies(models string) []string {
	pats := strings.Fields(strings.ReplaceAll(models, ",", " "))
	if len(pats) == 0 {
		return append([]string{}, Families...)
	}
	has := map[string]bool{}
	for _, p := range pats {
		p = strings.ToLower(p)
		if p == "*" {
			return append([]string{}, Families...)
		}
		stem := strings.TrimRight(p, "*")
		if f := FamilyOf(stem); f != "" {
			has[f] = true
			continue
		}
		switch {
		case strings.Contains(p, "anthropic"), strings.Contains(p, "claude"):
			has[Claude] = true
		case strings.Contains(p, "openai"), strings.Contains(p, "codex"), strings.Contains(p, "gpt"):
			has[Codex] = true
		}
	}
	out := []string{}
	for _, f := range Families {
		if has[f] {
			out = append(out, f)
		}
	}
	return out
}

// Allowance is one family's per-seat dollars (micro-dollars, 0 = none).
type Allowance struct {
	H5   int64
	Week int64
	D30  int64
}

// Get returns the window's amount.
func (a Allowance) Get(w string) int64 {
	switch w {
	case H5:
		return a.H5
	case D30:
		return a.D30
	}
	return a.Week
}

func (a *Allowance) set(w string, v int64) {
	switch w {
	case H5:
		a.H5 = v
	case D30:
		a.D30 = v
	default:
		a.Week = v
	}
}

// monthOf is a 30-day capacity: the tier's own, else its week × 30/7.
func monthOf(c Allowance) int64 {
	if c.D30 > 0 {
		return c.D30
	}
	return c.Week * 30 / 7
}

// DefaultCapacity is each catalog tier's usage capacity per window in
// US dollars at official API prices.
//
// DEFAULT ESTIMATES — not published by the vendors; the owner must
// confirm them. They can be replaced per tier with the instance kv key
// CapacityKey (JSON {"<tier>":{"h5":"<USD>","week":"<USD>"}}).
var DefaultCapacity = map[string]Allowance{
	"claude-pro":     {H5: 4_000_000, Week: 60_000_000},
	"claude-max-5x":  {H5: 20_000_000, Week: 300_000_000},
	"claude-max-20x": {H5: 80_000_000, Week: 1_200_000_000},
	"claude-ultra":   {H5: 80_000_000, Week: 1_200_000_000},
	"codex-plus":     {H5: 3_000_000, Week: 40_000_000},
	"codex-prolite":  {H5: 10_000_000, Week: 140_000_000},
	"codex-pro":      {H5: 30_000_000, Week: 400_000_000},
}

// CapacityKey is the kv key of the owner's capacity table override.
const CapacityKey = "upstream_capacity_usd"

// ErrInvalid is every malformed document.
var ErrInvalid = errors.New("familylimits: invalid document")

// Micros parses a USD decimal string (>= 0, <= 6 decimals, < $1,000,000).
func Micros(s string) (int64, bool) {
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

// Dollars renders micro-dollars as a short decimal ("5", "2.5").
func Dollars(m int64) string {
	whole := strconv.FormatInt(m/1_000_000, 10)
	frac := strings.TrimRight(strconv.FormatInt(m%1_000_000+1_000_000, 10)[1:], "0")
	if frac == "" {
		return whole
	}
	return whole + "." + frac
}

// windowDoc is {"h5":"5","week":"50"} (either may be absent).
type windowDoc map[string]string

// ParseSet reads a {"claude":{"h5":"..","week":".."},...} document
// (market_plans.limits, the capacity override); "" is empty.
func ParseSet(raw string) (map[string]map[string]int64, error) {
	out := map[string]map[string]int64{}
	if strings.TrimSpace(raw) == "" {
		return out, nil
	}
	var doc map[string]windowDoc
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		return nil, ErrInvalid
	}
	for k, ws := range doc {
		m := map[string]int64{}
		for w, v := range ws {
			if !knownWindow(w) {
				return nil, ErrInvalid
			}
			x, ok := Micros(v)
			if !ok {
				return nil, ErrInvalid
			}
			m[w] = x
		}
		out[k] = m
	}
	return out, nil
}

// CapacityTable is DefaultCapacity with the owner's per-tier override.
func CapacityTable(override string) map[string]Allowance {
	out := map[string]Allowance{}
	for k, v := range DefaultCapacity {
		out[k] = v
	}
	set, err := ParseSet(override)
	if err != nil {
		return out
	}
	for tier, ws := range set {
		a := out[tier]
		for w, v := range ws {
			a.set(w, v)
		}
		out[tier] = a
	}
	return out
}

// Capacity sums the counted upstream accounts per family (lapsed or
// unknown accounts count nothing).
func Capacity(rep upstreamseats.Report, table map[string]Allowance) map[string]Allowance {
	out := map[string]Allowance{}
	for _, a := range rep.Accounts {
		if a.Tier == "" || a.Source == upstreamseats.SourceLapsed || a.Source == upstreamseats.SourceUnknown {
			continue
		}
		c, ok := table[a.Tier]
		if !ok {
			continue
		}
		f := a.Agent
		x := out[f]
		x.H5 += c.H5
		x.Week += c.Week
		x.D30 += monthOf(c)
		out[f] = x
	}
	return out
}

// Plan is one local plan as the computation needs it.
type Plan struct {
	ID     int64
	Models string
	// Users is the number of active users on the plan (seats sold).
	Users int64
	// Overrides is market_plans.limits (family -> window -> micros).
	Overrides map[string]map[string]int64
	// SeatCap is the plan's seat cap (0 = none): its per-seat allowance
	// is the capacity ÷ SeatCap (owner rule 2026-11-12).
	SeatCap int64
	// Cost is a node-local plan's own cost limit per window (micros;
	// h5 = win5h_cost, week = week_cost, d30 = month_cost). Where set it
	// is the per-seat allowance of every family the plan allows, bounded
	// by that family's upstream capacity; an override still wins. Nil for
	// main-site plans (the centre's limits and the seat cap rule apply).
	Cost map[string]int64
}

// Compute returns per plan id the per-seat allowance of each family the
// plan allows: the override where set, else capacity ÷ the plan's seat
// cap when it has one, else capacity ÷ seats sold for that family (at
// least 1). A family with no capacity and no override
// gets no family limit.
func Compute(plans []Plan, capacity map[string]Allowance) map[int64]map[string]Allowance {
	sold := map[string]int64{}
	fams := map[int64][]string{}
	for _, p := range plans {
		fams[p.ID] = PlanFamilies(p.Models)
		for _, f := range fams[p.ID] {
			sold[f] += max(p.Users, 0)
		}
	}
	out := map[int64]map[string]Allowance{}
	for _, p := range plans {
		for _, f := range fams[p.ID] {
			var a Allowance
			for _, w := range Windows {
				v := int64(0)
				if c := capacity[f].Get(w); c > 0 {
					div := max(sold[f], 1)
					if p.SeatCap > 0 {
						div = p.SeatCap
					}
					v = c / div
					if v == 0 {
						v = 1
					}
				}
				if pc := p.Cost[w]; pc > 0 {
					v = pc
					if c := capacity[f].Get(w); c > 0 && c < pc {
						v = c
					}
				}
				if o, ok := p.Overrides[f][w]; ok {
					v = o
				}
				a.set(w, v)
			}
			// node 1.0.45: a weekly override (the centre's dollars, e.g.
			// from a pinned or measured capacity) without its own 30-day
			// value lifts the 30 days to at least week × 30/7, so the
			// tier table's month never cuts a seat below its week.
			if o, ok := p.Overrides[f][Week]; ok && o > 0 {
				if _, own := p.Overrides[f][D30]; !own && a.D30 > 0 && a.D30 < o*30/7 {
					a.D30 = o * 30 / 7
				}
			}
			if a.H5 == 0 && a.Week == 0 && a.D30 == 0 {
				continue
			}
			if out[p.ID] == nil {
				out[p.ID] = map[string]Allowance{}
			}
			out[p.ID][f] = a
		}
	}
	return out
}

// File is the moderation proxy's limits document.
type File struct {
	SchemaVersion int                                     `json:"schema_version"`
	Plans         map[string]map[string]map[string]string `json:"plans"`
	// Paused (1.0.15): families stopped on the whole node because every
	// upstream account of the family reached the weekly stop line.
	Paused map[string]Pause `json:"paused,omitempty"`
}

// Pause is one paused family: until (unix seconds) and the upstream
// weekly share that stopped it.
type Pause struct {
	Until int64 `json:"until"`
	Pct   int   `json:"pct"`
	// NoDate (1.0.27): the resume time is unknown; Until is only when the
	// entry lapses, never shown to buyers.
	NoDate bool `json:"no_date,omitempty"`
}

// Encode renders the computed allowances as the limits file (stable
// bytes: plan ids, families and windows sorted by encoding/json).
func Encode(c map[int64]map[string]Allowance) []byte { return EncodeWith(c, nil) }

// EncodeWith is Encode plus the paused families (none: same bytes as Encode).
func EncodeWith(c map[int64]map[string]Allowance, paused map[string]Pause) []byte {
	f := File{SchemaVersion: 1, Plans: map[string]map[string]map[string]string{}}
	if len(paused) > 0 {
		f.Paused = paused
	}
	ids := make([]int64, 0, len(c))
	for id := range c {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	for _, id := range ids {
		fam := map[string]map[string]string{}
		for f, a := range c[id] {
			ws := map[string]string{}
			if a.H5 > 0 {
				ws[H5] = Dollars(a.H5)
			}
			if a.Week > 0 {
				ws[Week] = Dollars(a.Week)
			}
			if a.D30 > 0 {
				ws[D30] = Dollars(a.D30)
			}
			fam[f] = ws
		}
		f.Plans[strconv.FormatInt(id, 10)] = fam
	}
	b, _ := json.Marshal(f)
	return append(b, '\n')
}

// Parse reads a limits file into plan id -> family -> allowance.
func Parse(b []byte) (map[int64]map[string]Allowance, error) {
	plans, _, err := ParseFile(b)
	return plans, err
}

// ParseFile reads a limits file with its paused families.
func ParseFile(b []byte) (map[int64]map[string]Allowance, map[string]Pause, error) {
	var f File
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil || f.SchemaVersion != 1 {
		return nil, nil, ErrInvalid
	}
	out := map[int64]map[string]Allowance{}
	for k, fams := range f.Plans {
		id, err := strconv.ParseInt(k, 10, 64)
		if err != nil || id < 1 {
			return nil, nil, ErrInvalid
		}
		m := map[string]Allowance{}
		for fam, ws := range fams {
			if fam != Claude && fam != Codex {
				return nil, nil, ErrInvalid
			}
			var a Allowance
			for w, v := range ws {
				x, ok := Micros(v)
				if !knownWindow(w) || !ok {
					return nil, nil, ErrInvalid
				}
				a.set(w, x)
			}
			m[fam] = a
		}
		out[id] = m
	}
	for fam, p := range f.Paused {
		if (fam != Claude && fam != Codex) || p.Until < 0 || p.Pct < 0 || p.Pct > 100 {
			return nil, nil, ErrInvalid
		}
	}
	return out, f.Paused, nil
}
