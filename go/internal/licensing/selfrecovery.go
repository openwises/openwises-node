package licensing

// selfrecovery.go: #26 instance self-recovery service entry
// (docs/agent-self-recovery.md). Reached only through the token endpoint
// with grant_type identity.SelfRecoveryGrantType; it never falls back to
// a refresh and never runs DDL.

import (
	"crypto/subtle"
	"unicode/utf8"

	"openwises/platform/internal/identity"
)

// selfRecoveryBarrier is a test-only hook (nil in production) run between
// the proof reservation and BEGIN IMMEDIATE.
var selfRecoveryBarrier func()

// SelfRecover re-issues an instance's access/refresh pair to the holder
// of its registered device key (docs/agent-self-recovery.md §4). The
// request carries the instance id and the heartbeat watermark the
// instance last verified (sequence, receipt id); the DPoP proof's ath is
// the SHA-256 of identity.SelfRecoveryStatement over exactly those
// values, so the device key signs them together with the server nonce.
//
// Refusals before the key matched are invalid_grant and change nothing.
// After the key matched they carry their own code and are audited
// (instance.self_recovery_refused): device_revoked (401), binding_changed
// / license_inactive / binding_not_verified (403), recovery_state_mismatch
// (409). Rate limit: slow_down (429).
func (s *InstanceService) SelfRecover(instanceID, clientID string, sequence int64, receiptID, rawProof, peer string) (_ *identity.TokenResult, retErr error) {
	if err := s.Gate(); err != nil {
		return nil, err
	}
	if !identity.IsClientID(identity.InstanceProfile, clientID) || instanceID == "" ||
		utf8.RuneCountInString(instanceID) > 200 || sequence < 0 ||
		(receiptID != "" && !Identifier(receiptID)) {
		return nil, identity.NewPairingError("invalid_request", 400)
	}
	statement := identity.SelfRecoveryStatement(s.Store.Origin, s.Store.SiteID, instanceID, sequence, receiptID)
	proof, err := s.proof(rawProof, TokenPath, &statement, "token", peer)
	if err != nil {
		return nil, err
	}
	defer func() { s.noteRefusal(retErr, proof, instanceID) }()
	// A replayed proof is refused here, before it can consume the
	// per-device budget.
	if err := s.Store.ReserveProof(proof); err != nil {
		return nil, err
	}
	if err := s.Store.LimitSelfRecovery(instanceID, proof.Thumbprint); err != nil {
		return nil, err
	}
	if selfRecoveryBarrier != nil {
		selfRecoveryBarrier()
	}
	var result *identity.TokenResult
	var soft *identity.PairingError
	err = s.Store.WithConn(func(c *identity.Conn) error {
		if err := c.BeginImmediate(); err != nil {
			return err
		}
		now := s.Store.Now()
		if err := s.Store.RequireSiteAllowed(c); err != nil {
			return err
		}
		reg, err := c.QueryRow("SELECT * FROM instance_registrations WHERE issuer=? AND site_id=? AND instance_id=?",
			s.Store.Origin, s.Store.SiteID, instanceID)
		if err != nil {
			return err
		}
		if reg == nil {
			soft = identity.NewPairingError("invalid_grant", 400)
			return nil
		}
		device, deviceSoft, hard := s.Store.SelfRecoveryDevice(c, reg.Str("device_id"), proof, now)
		if hard != nil {
			return hard
		}
		if deviceSoft != nil {
			soft = deviceSoft
			return nil
		}
		// From here on the requester proved the registered key: every
		// refusal is attributable and audited, and changes nothing else.
		refuse := func(code string, status int) error {
			soft = identity.NewPairingError(code, status)
			return s.Store.AuditSelfRecoveryRefused(c, device)
		}
		snapshot, err := s.snapshot(c, instanceID, now, true)
		if err != nil {
			if pe, ok := err.(*identity.PairingError); ok {
				return refuse(pe.Code, pe.Status)
			}
			return err
		}
		b := snapshot.Binding
		if reg.Str("owner_id") != b.OwnerID || reg.Str("order_id") != b.OrderID ||
			reg.Str("license_id") != b.LicenseID || snapshot.Revision < reg.Int("binding_revision") ||
			reg.Str("owner_id") != device.Str("user_id") {
			return refuse("binding_changed", 403)
		}
		// Same-device evidence: the instance's verified heartbeat
		// watermark must equal the center's exactly. A stale copy of the
		// state directory (or a lost heartbeat response) cannot match;
		// that case is the owner's.
		storedReceipt := ""
		if !reg.Null("last_receipt_id") {
			storedReceipt = reg.Str("last_receipt_id")
		}
		if reg.Int("sequence") != sequence ||
			subtle.ConstantTimeCompare([]byte(storedReceipt), []byte(receiptID)) != 1 {
			return refuse("recovery_state_mismatch", 409)
		}
		renewUntil := now + identity.RefreshTTL
		if snapshot.EntitlementEnd < renewUntil {
			renewUntil = snapshot.EntitlementEnd
		}
		result, err = s.Store.SelfRecoverInTransaction(c, device, renewUntil, now)
		return err
	})
	if err != nil {
		return nil, err
	}
	if soft != nil {
		return nil, soft
	}
	return result, nil
}
