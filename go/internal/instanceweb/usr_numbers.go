package instanceweb

import (
	"context"
	"math"
	"math/big"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Decimal handling for users._num and gateway.Limit.args: exact
// decimal.Decimal semantics on the subset of inputs that can occur
// (sign, digits with underscores, fraction, exponent, Infinity/NaN).

// usrDec is a parsed Decimal: special is "", "inf" or "nan".
type usrDec struct {
	neg     bool
	special string
	zero    bool
	// mag: >0 too large to matter, <0 too small but non-zero, 0 exact.
	mag int
	r   *big.Rat
}

func usrDigitsUnderscore(s string) bool {
	if s == "" || s[0] == '_' || s[len(s)-1] == '_' || strings.Contains(s, "__") {
		return false
	}
	for i := 0; i < len(s); i++ {
		if (s[i] < '0' || s[i] > '9') && s[i] != '_' {
			return false
		}
	}
	return true
}

// usrParseDecimal mirrors Decimal(str). ok=false is InvalidOperation.
func usrParseDecimal(s string) (usrDec, bool) {
	var d usrDec
	s = strings.TrimSpace(s)
	if s != "" && (s[0] == '+' || s[0] == '-') {
		d.neg = s[0] == '-'
		s = s[1:]
	}
	switch strings.ToLower(s) {
	case "inf", "infinity":
		d.special = "inf"
		return d, true
	case "nan", "snan":
		d.special = "nan"
		return d, true
	}
	if strings.HasPrefix(strings.ToLower(s), "nan") || strings.HasPrefix(strings.ToLower(s), "snan") {
		// NaN with diagnostic digits
		rest := strings.TrimLeft(strings.ToLower(s), "sna")
		if rest == "" || usrDigitsUnderscore(rest) {
			d.special = "nan"
			return d, true
		}
		return d, false
	}
	mant, exp := s, "0"
	if i := strings.IndexAny(s, "eE"); i >= 0 {
		mant, exp = s[:i], s[i+1:]
		e := exp
		if e != "" && (e[0] == '+' || e[0] == '-') {
			e = e[1:]
		}
		if !usrDigitsUnderscore(e) {
			return d, false
		}
	}
	intPart, frac, hasDot := strings.Cut(mant, ".")
	if intPart == "" && (!hasDot || frac == "") {
		return d, false
	}
	if intPart != "" && !usrDigitsUnderscore(intPart) || frac != "" && !usrDigitsUnderscore(frac) {
		return d, false
	}
	digits := strings.ReplaceAll(intPart+frac, "_", "")
	trimmed := strings.TrimLeft(digits, "0")
	e, err := strconv.ParseInt(strings.ReplaceAll(exp, "_", ""), 10, 64)
	if err != nil {
		// exponent beyond int64: Decimal keeps it; the value is huge or tiny
		if trimmed == "" {
			d.zero = true
			d.r = new(big.Rat)
			return d, true
		}
		if strings.HasPrefix(exp, "-") {
			d.mag = -1
		} else {
			d.mag = 1
		}
		return d, true
	}
	if trimmed == "" {
		d.zero = true
		d.r = new(big.Rat)
		return d, true
	}
	scale := e - int64(len(strings.ReplaceAll(frac, "_", "")))
	order := scale + int64(len(trimmed)) - 1
	switch {
	case order > 400:
		d.mag = 1
		return d, true
	case order < -400:
		d.mag = -1
		return d, true
	}
	n, _ := new(big.Int).SetString(trimmed, 10)
	r := new(big.Rat).SetInt(n)
	p := new(big.Int).Exp(big.NewInt(10), big.NewInt(int64(math.Abs(float64(scale)))), nil)
	if scale >= 0 {
		r.Mul(r, new(big.Rat).SetInt(p))
	} else {
		r.Quo(r, new(big.Rat).SetInt(p))
	}
	if d.neg {
		r.Neg(r)
	}
	d.r = r
	return d, true
}

var (
	usrMaxInt64  = new(big.Rat).SetInt(new(big.Int).SetUint64(math.MaxInt64))
	usrMaxCost   = new(big.Rat).SetFrac(new(big.Int).SetInt64(1<<53-1), big.NewInt(100))
	usrCent      = big.NewRat(1, 100)
	usrHundredth = big.NewRat(100, 1)
)

func usrIsIntegral(r *big.Rat) bool { return r.IsInt() }

func usrWholeCents(r *big.Rat) bool { return new(big.Rat).Mul(r, usrHundredth).IsInt() }

// usrNum mirrors users._num(v, int|float). v is the raw form value (nil
// for a missing field). Returns nil, int64 or float64.
func usrNum(v any, float bool) (any, error) {
	value := ""
	if v != nil {
		value = pyStr(v)
	}
	value = strings.ReplaceAll(usrPyStrip(value), ",", "")
	if value == "" {
		return nil, nil
	}
	if utf8.RuneCountInString(value) > 80 {
		return nil, userErr("数量必须为有效整数")
	}
	mult := int64(1)
	if !float {
		switch strings.ToUpper(value[len(value)-1:]) {
		case "K":
			mult = 1000
		case "M":
			mult = 1000000
		case "B":
			mult = 1000000000
		}
		if mult != 1 {
			value = value[:len(value)-1]
		}
	}
	d, ok := usrParseDecimal(value)
	if !ok {
		return nil, userErr("数字格式不对：{v}", "v", value)
	}
	if d.special != "" || d.neg && !d.zero {
		return nil, userErr("数字必须为有限的非负数")
	}
	if d.zero {
		return nil, nil
	}
	if !float {
		if d.mag != 0 {
			return nil, userErr("数量必须为有效整数")
		}
		r := new(big.Rat).Mul(d.r, new(big.Rat).SetInt64(mult))
		if !usrIsIntegral(r) || r.Cmp(usrMaxInt64) > 0 {
			return nil, userErr("数量必须为有效整数")
		}
		return r.Num().Int64(), nil
	}
	if d.mag > 0 || d.mag == 0 && d.r.Cmp(usrMaxCost) > 0 {
		return nil, userErr("费用上限超出有效范围")
	}
	if d.mag < 0 || d.r.Cmp(usrCent) < 0 || !usrWholeCents(d.r) {
		return nil, userErr("费用上限必须以0.01美元为单位")
	}
	f, _ := d.r.Float64()
	if math.IsInf(f, 0) || math.IsNaN(f) {
		return nil, userErr("数字必须为有限的非负数")
	}
	return f, nil
}

// usrPyStrip mirrors str.strip() (Unicode whitespace incl. \x1c-\x1f).
func usrPyStrip(s string) string { return strings.TrimFunc(s, usrPySpace) }

func usrPySpace(r rune) bool {
	switch r {
	case ' ', '\t', '\n', '\v', '\f', '\r', 0x1c, 0x1d, 0x1e, 0x1f, 0x85, 0xa0, 0x1680, 0x2028, 0x2029, 0x202f, 0x205f, 0x3000:
		return true
	}
	return r >= 0x2000 && r <= 0x200a
}

// usrPySplit mirrors str.split() with no arguments.
func usrPySplit(s string) []string { return strings.FieldsFunc(s, usrPySpace) }

// ---------- gateway.Limit ----------

// usrLimit is gateway.Limit: tokens is nil or a number, cost nil or a
// number (values as they come from the database or users._num).
type usrLimit struct {
	Period string
	Tokens any
	Cost   any
}

type usrValueError struct{ msg string }

func (e usrValueError) Error() string { return e.msg }

func usrPeriodOK(p string) bool {
	switch p {
	case "day", "week", "month":
		return true
	}
	if len(p) < 2 || p[0] < '1' || p[0] > '9' {
		return false
	}
	last := p[len(p)-1]
	if last != 'd' && last != 'h' {
		return false
	}
	for i := 1; i < len(p)-1; i++ {
		if p[i] < '0' || p[i] > '9' {
			return false
		}
	}
	return true
}

// usrLimitText is str(value) for the numeric kinds limits carry.
func usrLimitText(v any) string {
	switch x := v.(type) {
	case float64:
		return pyFloatRepr(x)
	case bool:
		if x {
			return "True"
		}
		return "False"
	}
	return pyStr(v)
}

// Args mirrors gateway.Limit.args().
func (l usrLimit) Args() ([]string, error) {
	if !usrPeriodOK(l.Period) {
		return nil, usrValueError{"bad limit period"}
	}
	p := l.Period
	if p == "month" {
		p = "30d"
	}
	out := []string{p}
	for _, part := range []struct {
		v        any
		flag     string
		integral bool
	}{{l.Tokens, "--tokens", true}, {l.Cost, "--cost", false}} {
		if part.v == nil {
			continue
		}
		text := usrLimitText(part.v)
		if utf8.RuneCountInString(text) > 80 {
			return nil, usrValueError{"invalid limit amount"}
		}
		d, ok := usrParseDecimal(text)
		if !ok {
			return nil, usrValueError{"invalid limit amount"}
		}
		if d.special != "" || d.neg && !d.zero {
			return nil, usrValueError{"invalid limit amount"}
		}
		if d.zero {
			continue
		}
		if part.integral {
			if d.mag != 0 || !usrIsIntegral(d.r) || d.r.Cmp(usrMaxInt64) > 0 {
				return nil, usrValueError{"invalid token limit"}
			}
			out = append(out, part.flag, d.r.Num().String())
			continue
		}
		if d.mag > 0 || d.mag == 0 && d.r.Cmp(usrMaxCost) > 0 {
			return nil, usrValueError{"cost limit exceeds supported range"}
		}
		if d.mag < 0 || d.r.Cmp(usrCent) < 0 || !usrWholeCents(d.r) {
			return nil, usrValueError{"cost limits require whole cents"}
		}
		out = append(out, part.flag, usrDecimalF(text))
	}
	if len(out) == 1 {
		return nil, usrValueError{"a limit requires a positive cap"}
	}
	return out, nil
}

// usrDecimalF is format(Decimal(text), "f") for the plain decimals that
// pass the cents check (no exponent: repr of such floats has none; an
// exponent form is expanded).
func usrDecimalF(text string) string {
	t := strings.TrimPrefix(strings.ReplaceAll(text, "_", ""), "+")
	if !strings.ContainsAny(t, "eE") {
		return t
	}
	d, _ := usrParseDecimal(t)
	// keep the exponent's scale: Decimal('25e-1') -> '2.5', '1e2' -> '100'
	i := strings.IndexAny(t, "eE")
	mant, exp := t[:i], t[i+1:]
	e, _ := strconv.Atoi(exp)
	_, frac, _ := strings.Cut(mant, ".")
	scale := len(frac) - e
	if scale < 0 {
		scale = 0
	}
	return d.r.FloatString(scale)
}

// usrLimitsFrom mirrors users._limits_from_dict.
func usrLimitsFrom(d map[string]any) []usrLimit {
	var out []usrLimit
	for _, p := range [][3]string{{"5h", "win5h_tokens", "win5h_cost"}, {"day", "day_tokens", "day_cost"},
		{"week", "week_tokens", "week_cost"}} {
		if truthy(d[p[1]]) || truthy(d[p[2]]) {
			out = append(out, usrLimit{p[0], d[p[1]], d[p[2]]})
		}
	}
	if truthy(d["month_tokens"]) || truthy(d["month_cost"]) {
		out = append(out, usrLimit{"month", d["month_tokens"], d["month_cost"]})
	} else {
		out = append(out, usrLimit{"month", int64(trackOnlyTokens), nil})
	}
	return out
}

var usrLimitFields = []string{"win5h_tokens", "win5h_cost", "day_tokens", "day_cost", "week_tokens", "week_cost",
	"month_tokens", "month_cost"}

// usrEffectiveLimits mirrors users.effective_limits.
func usrEffectiveLimits(user, plan map[string]any) []usrLimit {
	merged := map[string]any{}
	for _, f := range usrLimitFields {
		var uv, pv any
		if user != nil {
			uv = user[f]
		}
		if plan != nil {
			pv = plan[f]
		}
		if truthy(uv) {
			merged[f] = uv
		} else {
			merged[f] = pv
		}
	}
	return usrLimitsFrom(merged)
}

// usrPlanModels mirrors users.plan_models.
func usrPlanModels(plan map[string]any) []string {
	if plan == nil || !truthy(plan["models"]) {
		return []string{}
	}
	return usrPySplit(pyStr(plan["models"]))
}

// usrSetLimits mirrors gateway.set_limits: the validation prelude here,
// the CLI part through the seam.
func (a *App) usrSetLimits(ctx context.Context, keyID string, limits []usrLimit) error {
	if len(limits) > 5 {
		return usrValueError{"at most 5 limits per key"}
	}
	var order []string
	desired := map[string][]string{}
	for _, l := range limits {
		args, err := l.Args()
		if err != nil {
			return err
		}
		if _, ok := desired[args[0]]; !ok {
			order = append(order, args[0])
		}
		desired[args[0]] = args
	}
	if len(desired) != len(limits) {
		return usrValueError{"duplicate limit period"}
	}
	list := make([][]string, 0, len(order))
	for _, p := range order {
		list = append(list, desired[p])
	}
	return a.usrGW().SetLimits(ctx, keyID, list)
}

func (a *App) usrSetModels(ctx context.Context, keyID string, patterns []string) error {
	return a.usrGW().SetModels(ctx, keyID, patterns)
}
