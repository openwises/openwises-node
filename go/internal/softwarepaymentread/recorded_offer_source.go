package softwarepaymentread

import "openwises/platform/internal/portal"

// RecordedOfferSourceFields describes the frozen order source from the same
// validated snapshot. None of these values is customer/C/checkout authority.
type RecordedOfferSourceFields struct {
	Payment               Fields
	RecordedOfferID       string
	RecordedInterval      string
	RecordedIntervalCount int64
}

// RecordedOfferSource is immutable storage DATA. Its availability is not C
// qualification, fresh provider evidence or reconstruction of historical offers.
type RecordedOfferSource struct {
	fields    RecordedOfferSourceFields
	available bool
}

func (s RecordedOfferSource) Available() bool                   { return s.available }
func (s RecordedOfferSource) Fields() RecordedOfferSourceFields { return s.fields }
func (RecordedOfferSource) String() string                      { return "RecordedOfferSource(redacted)" }
func (s RecordedOfferSource) GoString() string                  { return s.String() }
func (RecordedOfferSource) MarshalJSON() ([]byte, error) {
	return []byte(`"RecordedOfferSource(redacted)"`), nil
}

// ReadRecordedOfferSource performs one fixed MAIN read. It validates that same
// rowset with the original payment reader before copying recorded order terms.
// Input IDs only select records; they do not authenticate or choose a C mapping.
func (r *Reader) ReadRecordedOfferSource(ownerID, factID string, observedAt int64) (RecordedOfferSource, error) {
	if r == nil || !r.enabled {
		return RecordedOfferSource{}, ErrDisabled
	}
	if !text(ownerID, true) || !text(factID, true) || len(ownerID) > 200 || len(factID) > 200 || observedAt < 0 || observedAt > maxInteger {
		return RecordedOfferSource{}, ErrInvalidSelector
	}
	if r.accounts == nil || r.accounts.Plane != portal.PlaneCustomer {
		return RecordedOfferSource{}, ErrUnavailable
	}
	rows, e := r.accounts.ReadSoftwarePaymentRows(ownerID, factID)
	if e != nil {
		return RecordedOfferSource{}, ErrUnavailable
	}
	payment, e := validate(rows, ownerID, factID, observedAt)
	if e != nil || !payment.Available() {
		return RecordedOfferSource{}, ErrUnavailable
	}
	offer, offerOK := rows.Order["offer_id"].(string)
	interval, intervalOK := rows.Order["interval"].(string)
	count, countOK := rows.Order["interval_count"].(int64)
	if !offerOK || !intervalOK || !countOK || !text(offer, true) {
		return RecordedOfferSource{}, ErrUnavailable
	}
	return RecordedOfferSource{available: true, fields: RecordedOfferSourceFields{Payment: payment.Fields(), RecordedOfferID: offer, RecordedInterval: interval, RecordedIntervalCount: count}}, nil
}
