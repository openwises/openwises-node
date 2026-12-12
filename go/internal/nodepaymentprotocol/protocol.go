package paymentprotocol

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"math/big"
	"regexp"
	"strconv"
	"strings"
)

type Object = map[string]any
type API func(provider, method, path string, data Object, idempotency string) (Object, error)
type Config struct{ values Object }

func NewConfig(v Object) Config {
	if v == nil {
		return Config{Object{}}
	}
	return Config{clone(v).(Object)}
}
func (c Config) get(key string) any { return c.values[key] }
func (c Config) object() Object {
	if c.values == nil {
		return Object{}
	}
	return clone(c.values).(Object)
}

// SourceError retains the Python error category for differential review.
// Callback errors are returned untouched and can carry ambiguous commits.
type SourceError struct{ Kind, Message string }

func (e *SourceError) Error() string         { return e.Message }
func sourceError(kind, message string) error { return &SourceError{kind, message} }
func paymentError(message string) error      { return sourceError("PaymentError", message) }
func ErrorKind(e error) string {
	if s, ok := e.(*SourceError); ok {
		return s.Kind
	}
	return "error"
}
func asObject(v any) Object {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return Object{}
}
func clone(v any) any {
	switch x := v.(type) {
	case map[string]any:
		if x == nil {
			return nil
		}
		m := Object{}
		for k, v := range x {
			m[k] = clone(v)
		}
		return m
	case []any:
		if x == nil {
			return nil
		}
		a := make([]any, len(x))
		for i, v := range x {
			a[i] = clone(v)
		}
		return a
	case *big.Int:
		return new(big.Int).Set(x)
	default:
		return v
	}
}
func truthy(v any) bool {
	switch x := v.(type) {
	case nil:
		return false
	case bool:
		return x
	case string:
		return x != ""
	case json.Number:
		if !strings.ContainsAny(string(x), ".eE") {
			n, ok := new(big.Int).SetString(string(x), 10)
			return ok && n.Sign() != 0
		}
		f, e := strconv.ParseFloat(string(x), 64)
		return (e == nil || math.IsInf(f, 0)) && f != 0
	case int:
		return x != 0
	case int64:
		return x != 0
	case float64:
		return x != 0
	case *big.Int:
		return x.Sign() != 0
	case []any:
		return len(x) > 0
	case map[string]any:
		return len(x) > 0
	}
	return true
}
func pyString(v any) string {
	switch x := v.(type) {
	case nil:
		return "None"
	case string:
		return x
	case bool:
		if x {
			return "True"
		}
		return "False"
	case json.Number:
		if !strings.ContainsAny(string(x), ".eE") {
			return string(x)
		}
		f, _ := x.Float64()
		return pyFloat(f)
	case float64:
		return pyFloat(x)
	case *big.Int:
		return x.String()
	default:
		return fmt.Sprint(v)
	}
}
func pyFloat(f float64) string {
	if math.IsNaN(f) {
		return "nan"
	}
	if math.IsInf(f, 1) {
		return "inf"
	}
	if math.IsInf(f, -1) {
		return "-inf"
	}
	absolute := math.Abs(f)
	if f == 0 || absolute >= 1e-4 && absolute < 1e16 {
		s := strconv.FormatFloat(f, 'f', -1, 64)
		if !strings.Contains(s, ".") {
			s += ".0"
		}
		return s
	}
	return strconv.FormatFloat(f, 'e', -1, 64)
}

func integer(v any) (*big.Int, bool) {
	var s string
	switch x := v.(type) {
	case json.Number:
		s = string(x)
		if strings.ContainsAny(s, ".eE") {
			return nil, false
		}
	case int:
		s = strconv.Itoa(x)
	case int64:
		s = strconv.FormatInt(x, 10)
	case *big.Int:
		return new(big.Int).Set(x), true
	default:
		return nil, false
	}
	n, ok := new(big.Int).SetString(s, 10)
	return n, ok
}

var safeReference = regexp.MustCompile(`^[A-Za-z0-9_]{1,200}$`)

func safeRef(v any) (string, error) {
	s := ""
	if truthy(v) {
		s = pyString(v)
	}
	if !safeReference.MatchString(s) {
		return "", paymentError("Invalid provider reference")
	}
	return s, nil
}
func SafeRef(v any) (string, error) { return safeRef(v) }
func providerOK(v string) bool      { return v == "stripe" || v == "nowpayments" }
func OrderContextHash(provider string, account any, environment string, revision any) (string, error) {
	if !providerOK(provider) || (environment != "test" && environment != "live") {
		return "", paymentError("Invalid payment context")
	}
	accountText, accountOK := account.(string)
	if !accountOK || !regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`).MatchString(accountText) {
		return "", paymentError("Merchant connection profile required")
	}
	revisionText, revisionOK := revision.(string)
	if !revisionOK || !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(revisionText) {
		return "", paymentError("Invalid frozen offer revision")
	}
	raw, _ := CanonicalNOW(Object{"provider": provider, "provider_account": account, "environment": environment, "offer_revision": revision})
	s := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(s[:]), nil
}
func StripeSignature(body []byte, header, secret string, clock float64) error {
	parts := map[string][]string{}
	for _, entry := range strings.Split(header, ",") {
		k, v, ok := strings.Cut(entry, "=")
		if !ok {
			return paymentError("Invalid webhook signature")
		}
		parts[k] = append(parts[k], v)
	}
	ts := parts["t"]
	if len(ts) == 0 {
		return paymentError("Invalid webhook signature")
	}
	stamp, ok := new(big.Int).SetString(strings.TrimSpace(ts[0]), 10)
	if !ok {
		return paymentError("Invalid webhook signature")
	}
	sf, _ := new(big.Float).SetInt(stamp).Float64()
	if math.Abs(clock-sf) > 300 {
		return paymentError("Invalid webhook signature")
	}
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte(stamp.String() + "."))
	m.Write(body)
	want := hex.EncodeToString(m.Sum(nil))
	for _, v := range parts["v1"] {
		if hmac.Equal([]byte(want), []byte(v)) {
			return nil
		}
	}
	return paymentError("Invalid webhook signature")
}
func get(m Object, k string, def any) any {
	v, ok := m[k]
	if !ok {
		return def
	}
	return v
}
func array(v any) []any {
	if x, ok := v.([]any); ok {
		return x
	}
	return nil
}
func numeric(v any) (*big.Rat, bool) {
	switch x := v.(type) {
	case bool:
		if x {
			return big.NewRat(1, 1), true
		}
		return big.NewRat(0, 1), true
	case json.Number:
		r, ok := new(big.Rat).SetString(string(x))
		return r, ok
	case int:
		return big.NewRat(int64(x), 1), true
	case int64:
		return big.NewRat(x, 1), true
	case *big.Int:
		return new(big.Rat).SetInt(x), true
	case float64:
		r := new(big.Rat).SetFloat64(x)
		return r, r != nil
	}
	return nil, false
}
func equal(a, b any) bool {
	if x, ok := numeric(a); ok {
		if y, yes := numeric(b); yes {
			return x.Cmp(y) == 0
		}
		return false
	}
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	x, xok := a.(string)
	y, yok := b.(string)
	return xok && yok && x == y
}

func requireAPI(api API, provider, method, path string) (Object, error) {
	if api == nil {
		return nil, paymentError("Payment protocol API required")
	}
	return api(provider, method, path, nil, "")
}
