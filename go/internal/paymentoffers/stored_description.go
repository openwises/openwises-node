package paymentoffers

import (
	"crypto/sha256"
	"encoding/hex"

	"openwises/platform/internal/portal"
)

// StoredOfferDescription describes caller-supplied DATA. Its type and revision
// do not attest database origin, a transaction, a paid offer or C authority.
// It deliberately differs from Snapshot and has no source-state method.
type StoredOfferDescription struct {
	fields        Fields
	raw, revision string
}

func (d StoredOfferDescription) Fields() Fields            { return d.fields }
func (d StoredOfferDescription) RawCanonicalBytes() []byte { return []byte(d.raw) }
func (d StoredOfferDescription) Revision() string          { return d.revision }
func (StoredOfferDescription) String() string              { return "OfferRowDescription(DATA,redacted)" }
func (d StoredOfferDescription) GoString() string          { return d.String() }
func (StoredOfferDescription) MarshalJSON() ([]byte, error) {
	return []byte(`"OfferRowDescription(DATA,redacted)"`), nil
}

// DescribeStoredData is pure formatting/shape validation, not source validation.
// Callers may fabricate data; an actual consumer must establish its own concrete
// source and same-transaction provenance. This function never borrows a DB.
// Inputs must remain stable during the call; no references to them are retained.
func DescribeStoredData(data portal.OperatorOfferData, expectedID string) (StoredOfferDescription, error) {
	if !reference.MatchString(expectedID) || !supported(data) {
		return StoredOfferDescription{}, ErrUnavailable
	}
	if !data.Found {
		return StoredOfferDescription{}, ErrNotFound
	}
	// canonical accepts only this exact map shape. Never let arbitrary extra
	// caller values reach its string assertion or enter the canonical hash.
	if len(data.Values) != len(layout) {
		return StoredOfferDescription{}, ErrUnavailable
	}
	values := make(map[string]any, len(layout))
	for name := range layout {
		v, ok := data.Values[name]
		if !ok {
			return StoredOfferDescription{}, ErrUnavailable
		}
		values[name] = v
	}
	f, ok := fields(values)
	if !ok || f.ID != expectedID {
		return StoredOfferDescription{}, ErrUnavailable
	}
	raw := canonical(values)
	digest := sha256.Sum256([]byte(raw))
	return StoredOfferDescription{fields: f, raw: raw, revision: hex.EncodeToString(digest[:])}, nil
}
