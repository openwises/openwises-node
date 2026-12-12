package paymentoffers

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"openwises/platform/internal/portal"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

var ErrUnavailable = errors.New("Canonical software offer source is unavailable")
var ErrNotFound = errors.New("Canonical software offer was not found")

type SourceState uint8

const (
	SourceUnavailable SourceState = iota
	SourceCanonicalStored
)

func (s SourceState) String() string {
	if s == SourceCanonicalStored {
		return "canonical_stored"
	}
	return "unavailable"
}

type Options struct{ Enabled bool }
type Reader struct {
	owner   *portal.Accounts
	root    string
	enabled bool
}

// Fields is an independent stored-row type. Enabled remains INTEGER0/1,
// not the paymentsvc DTO bool; no field is a paid-entitlement assertion.
type Fields struct {
	ID, ProductRef, Name, Currency, Kind, Interval     string
	Amount, Days, MaxInstances, Enabled, IntervalCount int64
}
type Snapshot struct {
	valid         bool
	fields        Fields
	raw, revision string
}

func (s Snapshot) Fields() Fields            { return s.fields }
func (s Snapshot) RawCanonicalBytes() []byte { return []byte(s.raw) }
func (s Snapshot) Revision() string          { return s.revision }
func (s Snapshot) SourceState() SourceState {
	if s.valid {
		return SourceCanonicalStored
	}
	return SourceUnavailable
}
func New(a *portal.Accounts, o *Options) (*Reader, error) {
	if a == nil || a.Plane != portal.PlaneCustomer {
		return nil, ErrUnavailable
	}
	r := &Reader{owner: a, root: a.Root}
	if o != nil {
		r.enabled = o.Enabled
	}
	return r, nil
}
func (r *Reader) Read(id string) (Snapshot, error) {
	if r == nil || !r.enabled {
		return Snapshot{}, fmt.Errorf("%w: reader disabled", ErrUnavailable)
	}
	if r.owner == nil || r.owner.Root != r.root || r.owner.Plane != portal.PlaneCustomer || !reference.MatchString(id) {
		return Snapshot{}, ErrUnavailable
	}
	data, e := r.owner.ReadOperatorOffer(id)
	if e != nil || !supported(data) {
		return Snapshot{}, ErrUnavailable
	}
	if !data.Found {
		return Snapshot{}, ErrNotFound
	}
	f, ok := fields(data.Values)
	if !ok || f.ID != id {
		return Snapshot{}, ErrUnavailable
	}
	raw := canonical(data.Values)
	sum := sha256.Sum256([]byte(raw))
	return Snapshot{valid: true, fields: f, raw: raw, revision: hex.EncodeToString(sum[:])}, nil
}

var reference = regexp.MustCompile(`^[A-Za-z0-9_-]{1,80}$`)

func fields(v map[string]any) (Fields, bool) {
	var f Fields
	ss := map[string]*string{"id": &f.ID, "product_ref": &f.ProductRef, "name": &f.Name, "currency": &f.Currency, "kind": &f.Kind, "interval": &f.Interval}
	for k, p := range ss {
		s, ok := v[k].(string)
		if !ok || !utf8.ValidString(s) {
			return f, false
		}
		*p = s
	}
	ints := map[string]*int64{"amount": &f.Amount, "days": &f.Days, "max_instances": &f.MaxInstances, "enabled": &f.Enabled, "interval_count": &f.IntervalCount}
	for k, p := range ints {
		n, ok := v[k].(int64)
		if !ok {
			return f, false
		}
		*p = n
	}
	if !reference.MatchString(f.ID) || !reference.MatchString(f.ProductRef) || utf8.RuneCountInString(f.Name) < 1 || utf8.RuneCountInString(f.Name) > 150 || strings.ContainsAny(f.Name, "\r\n\x00") || strings.TrimSpace(f.Name) == "" {
		return f, false
	}
	if f.Amount < 1 || f.Amount > 10000000 || f.Days < 1 || f.Days > 3650 || f.MaxInstances < 1 || f.MaxInstances > 100 || (f.Enabled != 0 && f.Enabled != 1) {
		return f, false
	}
	if f.Currency != "usd" && f.Currency != "eur" && f.Currency != "gbp" {
		return f, false
	}
	if f.Kind == "once" {
		if f.Interval != "" || f.IntervalCount != 1 {
			return f, false
		}
	} else if f.Kind == "subscription" {
		if f.Interval == "year" {
			if f.IntervalCount != 1 {
				return f, false
			}
		} else if f.Interval == "month" {
			if f.IntervalCount != 1 && f.IntervalCount != 3 && f.IntervalCount != 6 {
				return f, false
			}
		} else {
			return f, false
		}
	} else {
		return f, false
	}
	return f, true
}

// Canonical encoding matches the executed source checkout AST: sorted compact
// JSON, ensure_ascii=True, integer enabled, exact original lower-case keys.
func canonical(v map[string]any) string {
	keys := make([]string, 0, len(v))
	for k := range v {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		var value string
		if n, ok := v[k].(int64); ok {
			value = strconv.FormatInt(n, 10)
		} else {
			value = quote(v[k].(string))
		}
		parts = append(parts, quote(k)+":"+value)
	}
	return "{" + strings.Join(parts, ",") + "}"
}
func quote(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"', '\\':
			b.WriteByte('\\')
			b.WriteRune(r)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if r < 32 || r >= 127 {
				if r > 0xffff {
					r -= 0x10000
					fmt.Fprintf(&b, `\u%04x\u%04x`, 0xd800+(r>>10), 0xdc00+(r&1023))
				} else {
					fmt.Fprintf(&b, `\u%04x`, r)
				}
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
	return b.String()
}
