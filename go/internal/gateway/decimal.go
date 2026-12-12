package gateway

import (
	"math/big"
	"strconv"
	"strings"
)

// PyDecimal is the subset of Python's decimal.Decimal that the quota code uses:
// exact construction from text, finiteness/sign tests, integral and whole-cent
// checks, comparison with bounds, int() and format(d, "f").
type PyDecimal struct {
	Neg     bool
	Special byte     // 0 finite, 'i' infinity, 'n' quiet NaN, 's' signaling NaN
	Coef    *big.Int // finite only, >= 0
	Exp     int64
}

var bigTen = big.NewInt(10)

// ParsePyDecimal is decimal.Decimal(str). ok is false where Python raises
// InvalidOperation (ConversionSyntax).
func ParsePyDecimal(s string) (PyDecimal, bool) {
	t, ok := asciiNumeric(s)
	if !ok {
		return PyDecimal{}, false
	}
	t = strings.ReplaceAll(t, "_", "")
	d := PyDecimal{}
	if t != "" && (t[0] == '+' || t[0] == '-') {
		d.Neg = t[0] == '-'
		t = t[1:]
	}
	low := strings.ToLower(t)
	switch {
	case low == "inf" || low == "infinity":
		d.Special = 'i'
		return d, true
	case strings.HasPrefix(low, "snan") && allDigits(low[4:]):
		d.Special = 's'
		return d, true
	case strings.HasPrefix(low, "nan") && allDigits(low[3:]):
		d.Special = 'n'
		return d, true
	}
	mant, expPart := t, ""
	if i := strings.IndexAny(t, "eE"); i >= 0 {
		mant, expPart = t[:i], t[i+1:]
		e := expPart
		if e != "" && (e[0] == '+' || e[0] == '-') {
			e = e[1:]
		}
		if e == "" || !allDigits(e) {
			return PyDecimal{}, false
		}
	}
	intPart, fracPart, _ := strings.Cut(mant, ".")
	if intPart+fracPart == "" || !allDigits(intPart) || !allDigits(fracPart) {
		return PyDecimal{}, false
	}
	d.Coef, _ = new(big.Int).SetString(intPart+fracPart, 10)
	exp := big.NewInt(-int64(len(fracPart)))
	if expPart != "" {
		e, _ := new(big.Int).SetString(strings.TrimPrefix(expPart, "+"), 10)
		exp.Add(exp, e)
	}
	if !exp.IsInt64() {
		return PyDecimal{}, false // beyond any value this code can represent
	}
	d.Exp = exp.Int64()
	return d, true
}

func allDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if !isASCIIDigit(s[i]) {
			return false
		}
	}
	return true
}

func (d PyDecimal) IsFinite() bool { return d.Special == 0 }
func (d PyDecimal) IsZero() bool   { return d.Special == 0 && d.Coef.Sign() == 0 }

// Negative is "d < 0" for a finite d (negative zero is not below zero).
func (d PyDecimal) Negative() bool { return d.Special == 0 && d.Neg && d.Coef.Sign() != 0 }

func (d PyDecimal) digits() int64 { return int64(len(d.Coef.String())) }

// Adjusted is Decimal.adjusted() for a nonzero finite value.
func (d PyDecimal) Adjusted() int64 { return d.Exp + d.digits() - 1 }

// cmpAbs compares |d| (finite) with |r| for a rational bound.
func (d PyDecimal) cmpAbs(r *big.Rat) int {
	if d.Coef.Sign() == 0 {
		return -r.Sign() * r.Sign()
	}
	adj := d.Adjusted()
	if adj > 400 {
		return 1
	}
	if adj < -400 {
		if r.Sign() == 0 {
			return 1
		}
		return -1
	}
	return d.rat().Cmp(r)
}

func (d PyDecimal) rat() *big.Rat {
	r := new(big.Rat).SetInt(d.Coef)
	p := new(big.Int).Exp(bigTen, big.NewInt(abs64(d.Exp)), nil)
	if d.Exp >= 0 {
		r.Mul(r, new(big.Rat).SetInt(p))
	} else {
		r.Quo(r, new(big.Rat).SetInt(p))
	}
	return r
}

func abs64(i int64) int64 {
	if i < 0 {
		return -i
	}
	return i
}

// IsIntegral is "d == d.to_integral_value()" for a finite d.
func (d PyDecimal) IsIntegral() bool {
	if d.Exp >= 0 || d.Coef.Sign() == 0 {
		return true
	}
	if -d.Exp > d.digits() {
		return false
	}
	p := new(big.Int).Exp(bigTen, big.NewInt(-d.Exp), nil)
	return new(big.Int).Mod(d.Coef, p).Sign() == 0
}

// IsWholeCents is "d == d.quantize(Decimal('0.01'))" for 0.01 <= d < 1e14.
func (d PyDecimal) IsWholeCents() bool {
	e := d
	e.Exp += 2
	return e.IsIntegral()
}

// Int is int(d) for an integral finite d of bounded size.
func (d PyDecimal) Int() *big.Int {
	r := d.rat()
	v := new(big.Int).Quo(r.Num(), r.Denom())
	if d.Neg {
		v.Neg(v)
	}
	return v
}

// FormatF is format(d, "f") for a nonnegative finite d.
func (d PyDecimal) FormatF() string {
	s := d.Coef.String()
	if d.Exp >= 0 {
		if d.Coef.Sign() == 0 {
			return "0"
		}
		return s + strings.Repeat("0", int(d.Exp))
	}
	n := int(-d.Exp)
	if len(s) <= n {
		s = strings.Repeat("0", n-len(s)+1) + s
	}
	return s[:len(s)-n] + "." + s[len(s)-n:]
}

// Float is float(d) for a finite d (correctly rounded).
func (d PyDecimal) Float() float64 {
	sign := ""
	if d.Neg {
		sign = "-"
	}
	f, _ := strconv.ParseFloat(sign+d.Coef.String()+"e"+strconv.FormatInt(d.Exp, 10), 64)
	return f
}

var (
	ratMaxInt64 = new(big.Rat).SetInt(new(big.Int).SetUint64(1<<63 - 1))
	ratMaxCents = new(big.Rat).SetFrac(big.NewInt(1<<53-1), big.NewInt(100))
	ratOneCent  = big.NewRat(1, 100)
)

// GreaterThan reports d > r for a finite nonnegative d.
func (d PyDecimal) GreaterThan(r *big.Rat) bool { return d.cmpAbs(r) > 0 }

// LessThan reports d < r for a finite nonnegative d.
func (d PyDecimal) LessThan(r *big.Rat) bool { return d.cmpAbs(r) < 0 }

// MaxInt64Rat, MaxCentsRat and OneCentRat are the shared quota bounds:
// 2**63-1 tokens, Decimal(2**53-1)/100 dollars and 0.01 dollars.
func MaxInt64Rat() *big.Rat { return new(big.Rat).Set(ratMaxInt64) }
func MaxCentsRat() *big.Rat { return new(big.Rat).Set(ratMaxCents) }
func OneCentRat() *big.Rat  { return new(big.Rat).Set(ratOneCent) }
