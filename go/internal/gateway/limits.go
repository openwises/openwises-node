package gateway

import (
	"math"
	"regexp"
	"strconv"
	"strings"
)

// AmountKind is the Python type of a limit value.
type AmountKind byte

const (
	AmountInt   AmountKind = 'i'
	AmountFloat AmountKind = 'f'
	AmountStr   AmountKind = 's'
)

// Amount is a token or cost value as Python saw it: an int, a float or a str.
// Limit.Args validates str(value) exactly as gateway.Limit.args does.
type Amount struct {
	Kind  AmountKind
	Text  string  // decimal digits for ints, the str for strings
	Float float64 // floats
}

// Int returns an int amount.
func Int(i int64) *Amount { return &Amount{Kind: AmountInt, Text: strconv.FormatInt(i, 10)} }

// BigInt returns an int amount from decimal digits (Python ints are unbounded).
func BigInt(digits string) *Amount { return &Amount{Kind: AmountInt, Text: digits} }

// Float returns a float amount.
func Float(f float64) *Amount { return &Amount{Kind: AmountFloat, Float: f} }

// Str returns a string amount.
func Str(s string) *Amount { return &Amount{Kind: AmountStr, Text: s} }

// String is Python str(value).
func (a *Amount) String() string {
	if a.Kind == AmountFloat {
		return PyFloatRepr(a.Float)
	}
	return a.Text
}

// Truthy is Python bool(value).
func (a *Amount) Truthy() bool {
	if a == nil {
		return false
	}
	switch a.Kind {
	case AmountFloat:
		return a.Float != 0
	case AmountInt:
		return strings.TrimLeft(strings.TrimPrefix(a.Text, "-"), "0") != ""
	}
	return a.Text != ""
}

// Equal compares two amounts as Python == would for same-kind values.
func (a *Amount) Equal(b *Amount) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.Kind == b.Kind && a.String() == b.String()
}

// Limit is gateway.Limit: one capped period. Nil Tokens/Cost mean None.
type Limit struct {
	Period string
	Tokens *Amount
	Cost   *Amount
}

var rePeriod = regexp.MustCompile(`^(?:day|week|month|[1-9][0-9]*[dh])$`)

// Args is gateway.Limit.args: the CLI arguments for this limit, or a
// ValueError. Only whole-token and whole-cent positive caps are accepted.
func (l Limit) Args() ([]string, error) {
	if !rePeriod.MatchString(l.Period) {
		return nil, valErr("bad limit period")
	}
	p := l.Period
	if p == "month" {
		p = "30d"
	}
	a := []string{p}
	for _, dim := range []struct {
		v        *Amount
		flag     string
		integral bool
	}{{l.Tokens, "--tokens", true}, {l.Cost, "--cost", false}} {
		if dim.v == nil {
			continue
		}
		text := dim.v.String()
		if runeLen(text) > 80 {
			return nil, valErr("invalid limit amount")
		}
		d, ok := ParsePyDecimal(text)
		if !ok || !d.IsFinite() || d.Negative() {
			return nil, valErr("invalid limit amount")
		}
		if d.IsZero() {
			continue
		}
		if dim.integral {
			if !d.IsIntegral() || d.GreaterThan(ratMaxInt64) {
				return nil, valErr("invalid token limit")
			}
			a = append(a, dim.flag, d.Int().String())
		} else {
			if d.GreaterThan(ratMaxCents) {
				return nil, valErr("cost limit exceeds supported range")
			}
			if d.LessThan(ratOneCent) || !d.IsWholeCents() {
				return nil, valErr("cost limits require whole cents")
			}
			a = append(a, dim.flag, d.FormatF())
		}
	}
	if len(a) == 1 {
		return nil, valErr("a limit requires a positive cap")
	}
	return a, nil
}

// LimitUsage is one native limit window.
type LimitUsage struct {
	TokensUsed int64
	TokensCap  *int64
	CostUsed   float64
	CostCap    *float64
	Spent      bool
	Window     string
	Period     string
	PeriodCode string
}

// SetLimits validates first, then updates matching periods in place and stages
// additions before removals. The native CLI updates an existing period in
// place when `add` is omitted; its five-slot limit is checked before changes
// and existing caps are never disabled to make staging room. Callers
// compensate partial CLI failures.
func (c *Client) SetLimits(keyID string, limits []Limit) error {
	if len(limits) > 5 {
		return valErr("at most 5 limits per key")
	}
	var order []string
	desired := map[string][]string{}
	for _, l := range limits {
		args, err := l.Args()
		if err != nil {
			return err
		}
		if _, seen := desired[args[0]]; !seen {
			order = append(order, args[0])
		}
		desired[args[0]] = args
	}
	if len(desired) != len(limits) {
		return valErr("duplicate limit period")
	}
	return c.applyLimitArgs(keyID, order, desired)
}

// LimitFromArgs rebuilds the Limit that produced a Limit.Args() list and
// requires the round trip to be exact, so a caller holding pre-validated
// argument lists cannot pass anything Limit.Args() would not have produced.
func LimitFromArgs(args []string) (Limit, error) {
	bad := valErr("invalid limit arguments")
	if len(args) < 3 || len(args)%2 != 1 {
		return Limit{}, bad
	}
	l := Limit{Period: args[0]}
	for i := 1; i < len(args); i += 2 {
		switch {
		case args[i] == "--tokens" && l.Tokens == nil:
			l.Tokens = Str(args[i+1])
		case args[i] == "--cost" && l.Cost == nil:
			l.Cost = Str(args[i+1])
		default:
			return Limit{}, bad
		}
	}
	again, err := l.Args()
	if err != nil {
		return Limit{}, err
	}
	if strings.Join(again, "\x00") != strings.Join(args, "\x00") {
		return Limit{}, bad
	}
	return l, nil
}

// SetLimitArgs is SetLimits for callers that already hold Limit.Args() lists
// (the instance web layer's validation prelude). Every list is re-validated
// before the first CLI call; any invalid list makes zero CLI calls.
func (c *Client) SetLimitArgs(keyID string, args [][]string) error {
	limits := make([]Limit, 0, len(args))
	for _, a := range args {
		l, err := LimitFromArgs(a)
		if err != nil {
			return err
		}
		limits = append(limits, l)
	}
	return c.SetLimits(keyID, limits)
}

func (c *Client) applyLimitArgs(keyID string, order []string, desired map[string][]string) error {
	current, err := c.usage(keyID, true)
	if err != nil {
		return err
	}
	periods := make([]string, len(current))
	have := map[string]bool{}
	for i, u := range current {
		periods[i] = u.PeriodCode
		if u.PeriodCode == "" || have[u.PeriodCode] {
			return &Error{Msg: "Existing limit periods could not be verified."}
		}
		have[u.PeriodCode] = true
	}
	union := len(have)
	for p := range desired {
		if !have[p] {
			union++
		}
	}
	if union > 5 {
		return &Error{Msg: "Limit replacement requires a free staging slot."}
	}
	for _, period := range order {
		args := desired[period]
		var cmd []string
		if have[period] {
			// Explicit zeros remove a prior cap on the other dimension.
			complete := append([]string(nil), args...)
			if !contains(args, "--tokens") {
				complete = append(complete, "--tokens", "0")
			}
			if !contains(args, "--cost") {
				complete = append(complete, "--cost", "0")
			}
			cmd = append([]string{"gateway-key", "limit", keyID}, complete...)
		} else {
			cmd = append([]string{"gateway-key", "limit", keyID, "add"}, args...)
		}
		if _, err := c.run(cmd...); err != nil {
			return err
		}
	}
	for index := len(periods); index > 0; index-- {
		if _, ok := desired[periods[index-1]]; !ok {
			if _, err := c.run("gateway-key", "limit", keyID, "remove", strconv.Itoa(index)); err != nil {
				return err
			}
		}
	}
	return nil
}

func contains(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}

func (c *Client) usage(keyID string, strict bool) ([]LimitUsage, error) {
	if c.usageHook != nil {
		return c.usageHook(keyID, strict)
	}
	return c.Usage(keyID, strict)
}

const sp = `[` + PySpace + `]`

var (
	reNoLimit  = regexp.MustCompile(`^[^\r\n]+: no limit$`)
	reKeyLine  = regexp.MustCompile(`^Key` + sp + `+.+$`)
	reLimitHdr = regexp.MustCompile(`^Limit` + sp + `+([1-9][0-9]*)` + sp + `+(.+)$`)
	reWindow   = regexp.MustCompile(`^Window` + sp + `+(.+)$`)
	decimalRE  = `[0-9]+(?:\.[0-9]+)?`
	reTokS     = regexp.MustCompile(`^Tokens` + sp + `+([0-9]+) used(?: of ([0-9]+)(?:, -?[0-9]+ left)?|, no cap)(?: \([^()\r\n]*\))?$`)
	reCostS    = regexp.MustCompile(`^Cost` + sp + `+\$(` + decimalRE + `) used(?: of \$(` + decimalRE + `)(?:, \$?-?` + decimalRE + ` left)?|, no cap)(?: \([^()\r\n]*\))?$`)
	reStateS   = regexp.MustCompile(`^State` + sp + `+(open|spent(?:: requests are refused until .+)?)$`)
	rePerDay   = regexp.MustCompile(`^(?:per |this )day(?:,.*)?$`)
	rePerWeek  = regexp.MustCompile(`^(?:per |this )week(?:,.*)?$`)
	reEvery    = regexp.MustCompile(`^every ([1-9][0-9]*) (hour|day)s?(?:,.*)?$`)
	reCycle    = regexp.MustCompile(`^this ([1-9][0-9]*)-(hour|day) cycle(?:,.*)?$`)

	reLimitLoose = regexp.MustCompile(`^Limit` + sp + `+[0-9]+`)
	reDayLoose   = regexp.MustCompile(`^(?:per |this )day(?:,|$)`)
	reWeekLoose  = regexp.MustCompile(`^(?:per |this )week(?:,|$)`)
	reEveryLoose = regexp.MustCompile(`^every ([1-9][0-9]*) (hours|days)`)
	reCycleLoose = regexp.MustCompile(`^this ([1-9][0-9]*)-(hour|day) cycle`)
	reTokLoose   = regexp.MustCompile(`^Tokens` + sp + `+([0-9]+) used(?: of ([0-9]+))?`)
	reCostLoose  = regexp.MustCompile(`^Cost` + sp + `+\$([0-9.]+) used(?: of \$([0-9.]+))?`)
	errUsage     = &Error{Msg: "Gateway usage could not be verified."}
)

func strictPeriod(desc string) (string, bool) {
	if rePerDay.MatchString(desc) {
		return "day", true
	}
	if rePerWeek.MatchString(desc) {
		return "week", true
	}
	if m := reEvery.FindStringSubmatch(desc); m != nil {
		return m[1] + unit(m[2]), true
	}
	if m := reCycle.FindStringSubmatch(desc); m != nil {
		return m[1] + unit(m[2]), true
	}
	return "", false
}

func unit(u string) string {
	if strings.HasPrefix(u, "hour") {
		return "h"
	}
	return "d"
}

// Usage is gateway.usage: every limit's usage in the order the gateway lists
// them. strict validates each complete native window independently and
// returns a static GatewayError for anything not proven.
func (c *Client) Usage(keyID string, strict bool) ([]LimitUsage, error) {
	text, err := c.run("gateway-key", "limit", keyID, "list")
	if err != nil {
		return nil, err
	}
	if strict {
		out, ok := parseUsageStrict(text)
		if !ok {
			return nil, errUsage
		}
		return out, nil
	}
	return parseUsageLoose(text)
}

func parseUsageStrict(text string) ([]LimitUsage, bool) {
	var lines []string
	for _, l := range PySplitlines(text) {
		if s := PyStrip(l); s != "" {
			lines = append(lines, s)
		}
	}
	if len(lines) == 1 && reNoLimit.MatchString(lines[0]) {
		return []LimitUsage{}, true
	}
	if len(lines) == 0 {
		return nil, false
	}
	out := []LimitUsage{}
	var cur *LimitUsage
	fields := map[string]bool{}
	periods := map[string]bool{}
	keySeen, multi, index := false, false, 0
	finish := func() bool {
		if cur == nil || len(fields) != 4 || cur.PeriodCode == "" || periods[cur.PeriodCode] {
			return false
		}
		periods[cur.PeriodCode] = true
		out = append(out, *cur)
		return true
	}
	for _, line := range lines {
		if reKeyLine.MatchString(line) {
			if keySeen || cur != nil || len(out) > 0 {
				return nil, false
			}
			keySeen = true
			continue
		}
		if m := reLimitHdr.FindStringSubmatch(line); m != nil {
			if cur != nil {
				if !finish() {
					return nil, false
				}
			} else if len(out) > 0 {
				return nil, false
			}
			n, err := strconv.Atoi(m[1])
			if err != nil || n != index+1 {
				return nil, false
			}
			multi, index = true, index+1
			period, _, _ := strings.Cut(m[2], ",")
			code, ok := strictPeriod(period)
			if !ok {
				return nil, false
			}
			cur = &LimitUsage{Period: period, PeriodCode: code}
			fields = map[string]bool{}
			continue
		}
		if m := reWindow.FindStringSubmatch(line); m != nil {
			if cur == nil {
				if multi || len(out) > 0 {
					return nil, false
				}
				cur = &LimitUsage{}
			}
			if fields["Window"] {
				return nil, false
			}
			code, ok := strictPeriod(m[1])
			if !ok || cur.PeriodCode != "" && cur.PeriodCode != code {
				return nil, false
			}
			cur.Window, cur.PeriodCode = m[1], code
			fields["Window"] = true
			continue
		}
		if cur == nil || !fields["Window"] {
			return nil, false
		}
		if m := reTokS.FindStringSubmatch(line); m != nil {
			if fields["Tokens"] {
				return nil, false
			}
			used, err := strconv.ParseInt(m[1], 10, 64)
			if err != nil {
				return nil, false // documented: Python ints are unbounded
			}
			cur.TokensUsed, cur.TokensCap = used, nil
			if m[2] != "" {
				cp, err := strconv.ParseInt(m[2], 10, 64)
				if err != nil || cp <= 0 {
					return nil, false
				}
				cur.TokensCap = &cp
			}
			fields["Tokens"] = true
			continue
		}
		if m := reCostS.FindStringSubmatch(line); m != nil {
			if fields["Cost"] {
				return nil, false
			}
			cur.CostUsed, _ = strconv.ParseFloat(m[1], 64)
			cur.CostCap = nil
			if math.IsInf(cur.CostUsed, 0) {
				return nil, false
			}
			if m[2] != "" {
				cp, _ := strconv.ParseFloat(m[2], 64)
				if math.IsInf(cp, 0) || cp <= 0 {
					return nil, false
				}
				cur.CostCap = &cp
			}
			fields["Cost"] = true
			continue
		}
		if m := reStateS.FindStringSubmatch(line); m != nil {
			if fields["State"] {
				return nil, false
			}
			cur.Spent = strings.HasPrefix(m[1], "spent")
			fields["State"] = true
			continue
		}
		return nil, false
	}
	if !finish() {
		return nil, false
	}
	return out, true
}

// pySplitN is str.split(None, maxsplit).
func pySplitN(s string, maxsplit int) []string {
	var out []string
	rs := []rune(s)
	i := 0
	for len(out) < maxsplit {
		for i < len(rs) && IsPySpace(rs[i]) {
			i++
		}
		if i >= len(rs) {
			return out
		}
		j := i
		for j < len(rs) && !IsPySpace(rs[j]) {
			j++
		}
		out = append(out, string(rs[i:j]))
		i = j
	}
	for i < len(rs) && IsPySpace(rs[i]) {
		i++
	}
	if i < len(rs) {
		out = append(out, string(rs[i:]))
	}
	return out
}

func parseUsageLoose(text string) ([]LimitUsage, error) {
	out := []*LimitUsage{}
	var cur *LimitUsage
	for _, line := range PySplitlines(text) {
		s := PyStrip(line)
		switch {
		case reLimitLoose.MatchString(s):
			parts := pySplitN(s, 2)
			period := ""
			if len(parts) > 2 {
				period, _, _ = strings.Cut(parts[2], ",")
			}
			cur = &LimitUsage{Period: period}
			out = append(out, cur)
		case strings.HasPrefix(s, "Window"):
			if cur == nil || cur.Window != "" {
				cur = &LimitUsage{}
				out = append(out, cur)
			}
			cur.Window = ""
			if strings.Contains(s, " ") {
				if p := pySplitN(s, 1); len(p) > 1 {
					cur.Window = p[1]
				}
			}
			desc := cur.Period
			if desc == "" {
				desc = cur.Window
			}
			if reDayLoose.MatchString(desc) {
				cur.PeriodCode = "day"
			} else if reWeekLoose.MatchString(desc) {
				cur.PeriodCode = "week"
			} else if m := reEveryLoose.FindStringSubmatch(desc); m != nil {
				cur.PeriodCode = m[1] + unit(m[2])
			} else if m := reCycleLoose.FindStringSubmatch(desc); m != nil {
				cur.PeriodCode = m[1] + unit(m[2])
			}
		case cur == nil:
			continue
		default:
			if m := reTokLoose.FindStringSubmatch(s); m != nil {
				cur.TokensUsed, _ = strconv.ParseInt(m[1], 10, 64)
				cur.TokensCap = nil
				if m[2] != "" {
					v, _ := strconv.ParseInt(m[2], 10, 64)
					cur.TokensCap = &v
				}
			} else if m := reCostLoose.FindStringSubmatch(s); m != nil {
				f, ok := PyFloat(m[1])
				if !ok {
					return nil, valErr("could not convert string to float: " + pyRepr(m[1]))
				}
				cur.CostUsed, cur.CostCap = f, nil
				if m[2] != "" {
					g, ok := PyFloat(m[2])
					if !ok {
						return nil, valErr("could not convert string to float: " + pyRepr(m[2]))
					}
					cur.CostCap = &g
				}
			} else if strings.HasPrefix(s, "State") {
				cur.Spent = strings.Contains(s, "spent")
			}
		}
	}
	res := make([]LimitUsage, len(out))
	for i, u := range out {
		res[i] = *u
	}
	return res, nil
}
