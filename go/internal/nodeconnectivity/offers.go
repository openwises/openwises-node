package connectivity

import (
	"context"
	"fmt"
)

// OffersPath is the issue #8 public seat-plan report endpoint (centre
// instanceoffers). Same authentication as the heartbeat: the agent's
// DPoP-bound access token, a fresh proof per request.
const OffersPath = "/instance/v1/offers"

// ReportOffers sends the instance's public plan set (already validated
// by the caller; [] clears the centre's copy) and requires the exact
// accepted response {"accepted":true,"count":len(offers)}. It never
// changes the credential record except through the shared DPoP nonce
// challenge handling.
func (t *AgentTransport) ReportOffers(ctx context.Context, offers []any) error {
	return t.ReportOffersSeats(ctx, offers, nil)
}

// ReportOffersSeats is ReportOffers plus the node's seat report (seat
// sale cap, 2026-11-11), sent as the optional "seats" key when not nil:
// {"used":N,"cap":N,"verified":bool,"plans":{"<plan id>":N}}, counts only.
func (t *AgentTransport) ReportOffersSeats(ctx context.Context, offers []any, seats map[string]any) error {
	if err := t.Gate(); err != nil {
		return err
	}
	if offers == nil {
		offers = []any{}
	}
	return t.Credentials.Locked(func() error {
		rec, err := t.Credentials.Read()
		if err != nil {
			return err
		}
		phase, _ := rec.Str("phase")
		if phase != "ready" {
			return fmt.Errorf("%w: ready record required", ErrCredentials)
		}
		expiresAt, ok := rec.Int("access_expires_at")
		nowMs := int64(t.Credentials.Clock() * 1000)
		if !ok || expiresAt <= nowMs {
			return fmt.Errorf("%w: unexpired access required", ErrCredentials)
		}
		payload := map[string]any{
			"schema_version": int64(1),
			"instance_id":    t.Credentials.Binding.InstanceID,
			"offers":         offers,
		}
		if seats != nil {
			payload["seats"] = seats
		}
		access, _ := rec.Str("access")
		value, err := t.Request(ctx, rec, OffersPath, payload, &access)
		if err != nil {
			return err
		}
		valueRec, ok := value.(*Record)
		if !ok || len(valueRec.Keys()) != 2 {
			return fmt.Errorf("%w: offers response shape required", ErrCredentials)
		}
		accepted, ok := valueRec.Bool("accepted")
		if !ok || !accepted {
			return fmt.Errorf("%w: offers acceptance required", ErrCredentials)
		}
		count, ok := valueRec.Int("count")
		if !ok || count != int64(len(offers)) {
			return fmt.Errorf("%w: offers count required", ErrCredentials)
		}
		return nil
	})
}
