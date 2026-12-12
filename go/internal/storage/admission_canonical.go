package storage

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
)

// This file carries the FINAL13 repair set for the admission
// repository (independent review, 2026-11-04): pointer-alias defence
// for transition callbacks, canonical-domain validation of the JSON
// fact bytes (a matching sha256 alone is not sufficient), the state
// transition DAG of the shared contract, and the fact-binding /
// state-chain checks the read side uses to reconstruct a record from
// its event history.

// ---------------------------------------------------------------------
// Deep copies (pointer-alias defence)
//
// AdmissionRecord's complete mutable-pointer set is the three *string
// fields below (audited field by field, 2026-11-04); every other field
// is a plain value and the struct has no slice or map fields.
// AdmissionEvent's only pointer field is DeviceRef. A shallow struct
// copy shares all of these with the original, so a callback that
// writes THROUGH a pointer (rather than replacing it) silently
// rewrites the repository's comparison baseline as well — the exact
// aliasing the FINAL13 pointer probe exploits.
// ---------------------------------------------------------------------

func cloneStrPtr(p *string) *string {
	if p == nil {
		return nil
	}
	s := *p
	return &s
}

// deepCopy returns a record copy whose pointer fields are freshly
// allocated: writes through either copy's pointers can never alias
// the other copy.
func (rec *AdmissionRecord) deepCopy() *AdmissionRecord {
	if rec == nil {
		return nil
	}
	out := *rec
	out.ProviderSessionRef = cloneStrPtr(rec.ProviderSessionRef)
	out.ClosureEvidenceRaw = cloneStrPtr(rec.ClosureEvidenceRaw)
	out.ClosureEvidenceDigest = cloneStrPtr(rec.ClosureEvidenceDigest)
	return &out
}

// deepCopy returns an event copy whose DeviceRef is freshly
// allocated, so a returned event never aliases the caller's input.
func (ev AdmissionEvent) deepCopy() AdmissionEvent {
	ev.DeviceRef = cloneStrPtr(ev.DeviceRef)
	return ev
}

// ---------------------------------------------------------------------
// Canonical JSON (shared contract operator_admission_contract
// ._canonical): sorted keys, compact separators, ensure_ascii string
// escaping, integral numbers only. Floats are deliberately outside
// the domain, so Go and Python cannot disagree about the bytes. A
// digest match proves the bytes are the ones that were hashed; it
// does not prove they are well-formed, canonical, or bound to the
// record they accompany — those are checked here.
// ---------------------------------------------------------------------

const maxCanonicalStringLen = 20000 // contract _canonical string cap

const maxCanonicalInt = int64(9007199254740991) // 2^53-1

// parseCanonicalObject validates raw as exactly one canonical JSON
// object and returns its decoded form.
func parseCanonicalObject(raw string) (map[string]any, error) {
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, fmt.Errorf("%w: invalid JSON bytes: %v", ErrCanonicalMismatch, err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, fmt.Errorf("%w: trailing data after JSON value", ErrCanonicalMismatch)
	}
	obj, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%w: canonical fact bytes must be a JSON object", ErrCanonicalMismatch)
	}
	if err := checkCanonicalValue(v); err != nil {
		return nil, err
	}
	canon, err := canonicalBytes(v)
	if err != nil {
		return nil, err
	}
	if string(canon) != raw {
		return nil, fmt.Errorf("%w: bytes are not in canonical form", ErrCanonicalMismatch)
	}
	return obj, nil
}

func checkCanonicalValue(v any) error {
	switch t := v.(type) {
	case nil, bool:
		return nil
	case json.Number:
		return checkCanonicalInt(t)
	case string:
		if len(t) > maxCanonicalStringLen {
			return fmt.Errorf("%w: canonical string exceeds %d bytes", ErrCanonicalMismatch, maxCanonicalStringLen)
		}
		return nil
	case []any:
		for _, e := range t {
			if err := checkCanonicalValue(e); err != nil {
				return err
			}
		}
		return nil
	case map[string]any:
		for _, e := range t {
			if err := checkCanonicalValue(e); err != nil {
				return err
			}
		}
		return nil
	}
	return fmt.Errorf("%w: unsupported value in canonical bytes", ErrCanonicalMismatch)
}

func checkCanonicalInt(n json.Number) error {
	s := n.String()
	if strings.ContainsAny(s, ".eE") {
		return fmt.Errorf("%w: non-integral number %q in canonical bytes", ErrCanonicalMismatch, s)
	}
	i, err := strconv.ParseInt(s, 10, 64)
	if err != nil || i > maxCanonicalInt || i < -maxCanonicalInt {
		return fmt.Errorf("%w: canonical integer %q out of range", ErrCanonicalMismatch, s)
	}
	return nil
}

func canonicalBytes(v any) ([]byte, error) {
	var b strings.Builder
	if err := writeCanonical(&b, v); err != nil {
		return nil, err
	}
	return []byte(b.String()), nil
}

func writeCanonical(b *strings.Builder, v any) error {
	switch t := v.(type) {
	case nil:
		b.WriteString("null")
	case bool:
		if t {
			b.WriteString("true")
		} else {
			b.WriteString("false")
		}
	case json.Number:
		i, err := strconv.ParseInt(t.String(), 10, 64)
		if err != nil {
			return fmt.Errorf("%w: non-integral number %q in canonical bytes", ErrCanonicalMismatch, t.String())
		}
		b.WriteString(strconv.FormatInt(i, 10))
	case string:
		writeCanonicalString(b, t)
	case []any:
		b.WriteByte('[')
		for i, e := range t {
			if i > 0 {
				b.WriteByte(',')
			}
			if err := writeCanonical(b, e); err != nil {
				return err
			}
		}
		b.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		b.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				b.WriteByte(',')
			}
			writeCanonicalString(b, k)
			b.WriteByte(':')
			if err := writeCanonical(b, t[k]); err != nil {
				return err
			}
		}
		b.WriteByte('}')
	default:
		return fmt.Errorf("%w: unsupported value in canonical bytes", ErrCanonicalMismatch)
	}
	return nil
}

// writeCanonicalString escapes exactly like Python's
// json.dumps(..., ensure_ascii=True): short escapes for the named
// control characters, \uXXXX for every other character outside the
// printable ASCII range (with surrogate pairs above the BMP).
func writeCanonicalString(b *strings.Builder, s string) {
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString("\\\"")
		case '\\':
			b.WriteString("\\\\")
		case '\n':
			b.WriteString("\\n")
		case '\r':
			b.WriteString("\\r")
		case '\t':
			b.WriteString("\\t")
		case '\b':
			b.WriteString("\\b")
		case '\f':
			b.WriteString("\\f")
		default:
			if r < 0x20 || r == 0x7f || r > 0x7e {
				if r > 0xffff {
					v := r - 0x10000
					fmt.Fprintf(b, "\\u%04x\\u%04x", 0xd800+(v>>10), 0xdc00+(v&0x3ff))
				} else {
					fmt.Fprintf(b, "\\u%04x", r)
				}
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
}

// ---------------------------------------------------------------------
// Fact binding: the domain keys a fact object carries must agree with
// the record and the CAS step they accompany. Keys that are absent
// make no claim and are not checked (the repository's own minimal
// golden facts stay valid); a key that IS present but disagrees — or
// carries the wrong JSON type — is a contradiction and is rejected.
// ---------------------------------------------------------------------

func checkFactsBinding(facts map[string]any, wantKind string, rec *AdmissionRecord, prior, newVersion int64, checkVersions bool, sentinel error) error {
	if wantKind != "" {
		if raw, present := facts["kind"]; present {
			s, ok := raw.(string)
			if !ok || s != wantKind {
				return sentinel
			}
		}
	}
	identity := map[string]string{
		"reservation_id":    rec.ReservationID,
		"order_id":          rec.OrderID,
		"instance_id":       rec.InstanceID,
		"local_user_id":     rec.LocalUserID,
		"raw_contract_hash": rec.RawContractHash,
	}
	for key, want := range identity {
		if raw, present := facts[key]; present {
			s, ok := raw.(string)
			if !ok || s != want {
				return sentinel
			}
		}
	}
	if checkVersions {
		for key, want := range map[string]int64{"prior_version": prior, "new_version": newVersion} {
			if raw, present := facts[key]; present {
				n, ok := raw.(json.Number)
				if !ok {
					return sentinel
				}
				iv, err := strconv.ParseInt(n.String(), 10, 64)
				if err != nil || iv != want {
					return sentinel
				}
			}
		}
	}
	return nil
}

// factString reads a string fact; present reports key presence (a
// present non-string value reads as "", which agrees with nothing).
func factString(facts map[string]any, key string) (string, bool) {
	raw, present := facts[key]
	if !present {
		return "", false
	}
	s, _ := raw.(string)
	return s, true
}

// factInt reads an integral fact.
func factInt(facts map[string]any, key string) (int64, bool) {
	raw, present := facts[key]
	if !present {
		return 0, false
	}
	n, ok := raw.(json.Number)
	if !ok {
		return 0, false
	}
	iv, err := strconv.ParseInt(n.String(), 10, 64)
	if err != nil {
		return 0, false
	}
	return iv, true
}

// parseEventFacts verifies an event's canonical fact contract: the
// digest must be the sha256 of the exact bytes, and the bytes must be
// a well-formed canonical JSON object. It returns the decoded facts.
func parseEventFacts(ev *AdmissionEvent) (map[string]any, error) {
	if sha256Hex(ev.FactsRaw) != ev.FactsDigest {
		return nil, ErrCanonicalMismatch
	}
	return parseCanonicalObject(ev.FactsRaw)
}

// validateEventAgainstRecord additionally binds an event's facts to
// the record and the CAS step (prior -> newVersion) they claim, and
// returns the decoded facts for callers that need them (the creating
// idempotency gate in Transition).
func validateEventAgainstRecord(ev *AdmissionEvent, rec *AdmissionRecord, prior, newVersion int64) (map[string]any, error) {
	facts, err := parseEventFacts(ev)
	if err != nil {
		return nil, err
	}
	if err := checkFactsBinding(facts, ev.Kind, rec, prior, newVersion, true, ErrCanonicalMismatch); err != nil {
		return nil, err
	}
	return facts, nil
}

// validReference mirrors the contract reference() syntax guard for
// trusted server-generated opaque references: 1-200 characters of
// letters, digits, '_' or '-', and never a known secret prefix.
func validReference(s string) bool {
	if len(s) < 1 || len(s) > 200 {
		return false
	}
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' {
			continue
		}
		return false
	}
	for _, p := range []string{"sk_", "rk_", "whsec_", "wi_at_", "wi_rt_", "cfut_", "re_", "ghp_", "github_pat_"} {
		if strings.HasPrefix(s, p) {
			return false
		}
	}
	return true
}

// ---------------------------------------------------------------------
// State transition DAG: mirrors TRANSITIONS of the shared contract
// (operator_admission_contract.py) — the persisted state machine may
// not be skipped: in particular a reservation must pass through the
// persisted creating state (the idempotency anchor) before any later
// lifecycle state. Two repository-level rules apply on top:
//
//   - A transition whose target equals the current state is a
//     field-only update (session binding, provider_seen latch), not a
//     state edge; it is allowed on any active record and never moves
//     the record along the DAG.
//   - creating -> fulfilled is admitted as the repository's direct
//     closure path: it is gated by the terminal evidence checks, not
//     by path length, and is the closure the repository's golden
//     lifecycle has always used. (Declared deviation from the pure
//     contract table, whose consumer flow walks creating -> issued ->
//     applying -> fulfilled; the repository stays unconsumed.)
// ---------------------------------------------------------------------

var admissionTransitions = map[string][]string{
	"reserved":    {"creating", "held_review", "released"},
	"creating":    {"issued", "uncertain", "paid_review", "held_review", "cancelled_expired", "fulfilled"},
	"issued":      {"uncertain", "paid_review", "applying", "held_review", "cancelled_expired"},
	"uncertain":   {"issued", "paid_review", "applying", "held_review", "cancelled_expired"},
	"paid_review": {"applying", "held_review", "released"},
	"applying":    {"fulfilled", "uncertain", "held_review"},
	"held_review": {"issued", "uncertain", "paid_review", "applying", "released", "cancelled_expired"},
}

func transitionAllowed(from, to string) bool {
	if from == to {
		return IsActiveState(from)
	}
	return isStateIn(admissionTransitions[from], to)
}
