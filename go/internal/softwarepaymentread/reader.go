// Package softwarepaymentread describes recorded software-payment evidence only.
package softwarepaymentread

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"openwises/platform/internal/paymentprotocol"
	"openwises/platform/internal/portal"
)

var (
	ErrDisabled        = errors.New("recorded software payment reader is disabled")
	ErrUnavailable     = errors.New("recorded software payment evidence is unavailable")
	ErrInvalidSelector = errors.New("recorded software payment selector is invalid")
)

const maxInteger int64 = 9007199254740991

var hex64 = regexp.MustCompile(`^[0-9a-f]{64}$`)

type Options struct{ Enabled bool }
type Reader struct {
	accounts *portal.Accounts
	enabled  bool
}

// Fields are descriptive public identifiers and recorded terms, never authority.
type Fields struct {
	State, OwnerID, FactID, OrderID, ProductRef, Kind, Provider, ReceiptID, LicenseID                                                                        string
	OfferRevision, ContextHash, Fingerprint, Currency                                                                                                        string
	Amount, Days, MaxInstances, FactCreated, FactSupportedEnd, CurrentLicenseEnd, SupportedUntil, CurrentLicenseRevision, AppliedAt, DeliveredAt, ObservedAt int64
	AuthorizesCheckout, QualifiesC, ApprovesSoftwareRights, ProviderFresh, HistoricalOfferReconstructed                                                      bool
}
type Snapshot struct {
	fields    Fields
	available bool
}

func (s Snapshot) Fields() Fields { return s.fields }

// Implicit logging never exports customer/order/provider references.
func (s Snapshot) String() string   { return "RecordedSoftwarePayment(redacted)" }
func (s Snapshot) GoString() string { return s.String() }
func (s Snapshot) Available() bool  { return s.available }
func New(a *portal.Accounts, opts *Options) *Reader {
	return &Reader{accounts: a, enabled: opts != nil && opts.Enabled}
}
func text(v any, required bool) bool {
	s, ok := v.(string)
	if !ok || !utf8.ValidString(s) || len(s) > 16384 || (required && s == "") {
		return false
	}
	for _, r := range s {
		if r < 32 || r == 127 {
			return false
		}
	}
	return true
}
func number(v any, min, max int64) bool { n, ok := v.(int64); return ok && n >= min && n <= max }
func validRow(row map[string]any) bool {
	if row == nil {
		return false
	}
	for _, v := range row {
		switch v.(type) {
		case int64:
			if !number(v, 0, maxInteger) {
				return false
			}
		case string:
			if !text(v, false) {
				return false
			}
		default:
			return false
		}
	}
	return true
}
func same(a map[string]any, ak string, b map[string]any, bk string) bool { return a[ak] == b[bk] }
func asciiQuote(s string) string {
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
			if r < 32 || r > 126 {
				if r <= 0xffff {
					fmt.Fprintf(&b, `\u%04x`, r)
				} else {
					h, l := utf16.EncodeRune(r)
					fmt.Fprintf(&b, `\u%04x\u%04x`, h, l)
				}
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
	return b.String()
}

// fingerprint uses the original twelve-field Python ensure_ascii compact form;
// NOW callback canonicalization has different Unicode semantics and is not used.
func fingerprint(f map[string]any) string {
	keys := []string{"owner_id", "order_id", "product_ref", "receipt_provider", "receipt_id", "amount", "currency", "period_end", "days", "max_instances", "created", "context_hash"}
	sort.Strings(keys)
	parts := []string{}
	for _, k := range keys {
		v := f[k]
		s := ""
		switch x := v.(type) {
		case string:
			s = asciiQuote(x)
		case int64:
			s = strconv.FormatInt(x, 10)
		default:
			return ""
		}
		parts = append(parts, asciiQuote(k)+":"+s)
	}
	h := sha256.Sum256([]byte("{" + strings.Join(parts, ",") + "}"))
	return hex.EncodeToString(h[:])
}

// ReadRecordedFact captures stored facts at one real snapshot, not an as-of
// database query or provider-fresh risk assessment. observedAt must not precede
// any included recorded transition. Inputs select data; they do not authenticate.
func (r *Reader) ReadRecordedFact(ownerID, factID string, observedAt int64) (Snapshot, error) {
	if r == nil || !r.enabled {
		return Snapshot{}, ErrDisabled
	}
	if !text(ownerID, true) || !text(factID, true) || len(ownerID) > 200 || len(factID) > 200 || observedAt < 0 || observedAt > maxInteger {
		return Snapshot{}, ErrInvalidSelector
	}
	if r.accounts == nil || r.accounts.Plane != portal.PlaneCustomer {
		return Snapshot{}, ErrUnavailable
	}
	rows, e := r.accounts.ReadSoftwarePaymentRows(ownerID, factID)
	if e != nil {
		return Snapshot{}, ErrUnavailable
	}
	return validate(rows, ownerID, factID, observedAt)
}
func validate(rows portal.SoftwarePaymentRows, ownerID, factID string, at int64) (Snapshot, error) {
	b, f, o, rc, a, d, l := rows.Buyer, rows.Fact, rows.Order, rows.Receipt, rows.Applied, rows.Delivery, rows.License
	bad := func() (Snapshot, error) { return Snapshot{}, ErrUnavailable }
	for _, row := range []map[string]any{b, f, o, rc, a, d, l} {
		if !validRow(row) {
			return bad()
		}
	}
	if b["id"] != ownerID || b["role"] != "buyer" || b["verified"] != int64(1) || b["disabled"] != int64(0) || f["id"] != factID || f["owner_id"] != ownerID {
		return bad()
	}
	for _, p := range []struct {
		row  map[string]any
		keys []string
	}{{f, []string{"id", "owner_id", "order_id", "product_ref", "receipt_provider", "receipt_id", "currency", "context_hash"}}, {o, []string{"id", "owner_id", "offer_id", "product_ref", "provider", "provider_ref", "state", "provider_account", "environment", "offer_revision", "context_hash"}}, {a, []string{"fact_id", "receipt_provider", "receipt_id", "fingerprint", "order_id", "license_id"}}, {l, []string{"license_id", "owner_id", "product_ref", "context_hash"}}} {
		for _, k := range p.keys {
			if !text(p.row[k], true) {
				return bad()
			}
		}
	}
	for _, k := range []string{"owner_id", "product_ref", "amount", "currency", "days", "max_instances", "context_hash"} {
		if !same(f, k, o, k) {
			return bad()
		}
	}
	if !same(f, "order_id", o, "id") || !same(f, "receipt_provider", o, "provider") || !same(f, "receipt_provider", rc, "provider") || !same(f, "receipt_id", rc, "receipt_id") || !same(f, "order_id", rc, "order_id") {
		return bad()
	}
	for _, k := range []string{"amount", "currency", "period_end", "context_hash"} {
		if !same(f, k, rc, k) {
			return bad()
		}
	}
	if rc["state"] != "verified" || (o["state"] != "verified" && o["state"] != "refunded") {
		return bad()
	}
	context, e := paymentprotocol.OrderContextHash(o["provider"].(string), o["provider_account"], o["environment"].(string), o["offer_revision"])
	if e != nil || context != f["context_hash"] || !hex64.MatchString(context) {
		return bad()
	}
	if !same(a, "fact_id", f, "id") || !same(a, "receipt_provider", f, "receipt_provider") || !same(a, "receipt_id", f, "receipt_id") || !same(a, "order_id", f, "order_id") || !same(d, "fact_id", f, "id") || !same(d, "license_id", a, "license_id") || !same(l, "license_id", a, "license_id") || !same(l, "order_id", f, "order_id") {
		return bad()
	}
	for _, k := range []string{"owner_id", "product_ref", "max_instances", "context_hash"} {
		if !same(f, k, l, k) {
			return bad()
		}
	}
	fp := fingerprint(f)
	if fp == "" || a["fingerprint"] != fp {
		return bad()
	}
	if !number(f["amount"], 1, 10000000) || !number(f["days"], 1, 3650) || !number(f["max_instances"], 1, 100) || !number(l["revision"], 1, maxInteger) {
		return bad()
	}
	currency := f["currency"].(string)
	if currency != "usd" && currency != "eur" && currency != "gbp" {
		return bad()
	}
	created := f["created"].(int64)
	if !number(b["created"], 0, created) || !number(o["created"], 0, created) || !number(o["updated"], o["created"].(int64), at) || !number(rc["created"], 0, created) || !number(f["created"], 0, at) || !number(a["applied_at"], created, at) || !number(d["delivered"], a["applied_at"].(int64), at) {
		return bad()
	}
	kind, kok := o["kind"].(string)
	interval, iok := o["interval"].(string)
	count, cok := o["interval_count"].(int64)
	if !kok || !iok || !cok {
		return bad()
	}
	end := int64(0)
	if kind == "once" {
		if interval != "" || count != 1 || f["period_end"] != int64(0) || created > maxInteger-f["days"].(int64)*86400 {
			return bad()
		}
		end = created + f["days"].(int64)*86400
	} else if kind == "subscription" {
		if (interval != "month" && interval != "year") || (count != 1 && count != 3 && count != 6) || (interval == "year" && count != 1) || created > maxInteger-400*86400 || !number(f["period_end"], created+1, created+400*86400) {
			return bad()
		}
		end = f["period_end"].(int64)
	} else {
		return bad()
	}
	if !number(l["entitlement_end"], end, maxInteger) {
		return bad()
	}
	if kind == "once" && (l["entitlement_end"] != end || l["revision"] != int64(1)) {
		return bad()
	}
	state := "applied_verified"
	if o["state"] == "refunded" {
		state = "refunded"
	} else if at >= end {
		state = "expired_recorded_support"
	}
	fields := Fields{State: state, OwnerID: ownerID, FactID: factID, OrderID: f["order_id"].(string), ProductRef: f["product_ref"].(string), Kind: kind, Provider: f["receipt_provider"].(string), ReceiptID: f["receipt_id"].(string), LicenseID: l["license_id"].(string), OfferRevision: o["offer_revision"].(string), ContextHash: context, Fingerprint: fp, Currency: currency, Amount: f["amount"].(int64), Days: f["days"].(int64), MaxInstances: f["max_instances"].(int64), FactCreated: created, FactSupportedEnd: end, CurrentLicenseEnd: l["entitlement_end"].(int64), SupportedUntil: end, CurrentLicenseRevision: l["revision"].(int64), AppliedAt: a["applied_at"].(int64), DeliveredAt: d["delivered"].(int64), ObservedAt: at}
	return Snapshot{fields: fields, available: true}, nil
}
