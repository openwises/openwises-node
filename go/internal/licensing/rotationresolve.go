package licensing

// rotationresolve.go: crash-safe rotation resolve service entry
// (docs/agent-rotation-resolve.md). Reached only through the token
// endpoint with grant_type identity.RotationResolveGrantType; it never
// falls back to a refresh and never runs DDL.

import (
	"regexp"
	"unicode/utf8"

	"openwises/platform/internal/identity"
)

// rotationResolveBarrier is a test-only hook (nil in production) run
// between the proof reservation and BEGIN IMMEDIATE.
var rotationResolveBarrier func()

var resolveRotationIDRe = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)

// ResolveRotation re-issues an instance's pair after an interrupted
// rotation (or code exchange) to the holder of its registered device key
// that presents the chain point it persisted before the interruption:
// the old refresh token ("" for an interrupted exchange) and the
// rotation id ("" for a legacy rotation). The DPoP proof's ath is the
// SHA-256 of identity.RotationResolveStatement over exactly those values.
//
// Refusals before the key matched are invalid_grant and change nothing.
// After the key matched they are audited
// (instance.rotation_resolve_refused): device_revoked / device_expired /
// node_removed (401),
// binding_changed / license_inactive / binding_not_verified (403),
// rotation_stale (409). Rate limit: slow_down (429).
func (s *InstanceService) ResolveRotation(instanceID, clientID, rotationID, refreshToken, rawProof, peer string) (_ *identity.TokenResult, retErr error) {
	if err := s.Gate(); err != nil {
		return nil, err
	}
	if !identity.IsClientID(identity.InstanceProfile, clientID) || instanceID == "" ||
		utf8.RuneCountInString(instanceID) > 200 ||
		(rotationID != "" && !resolveRotationIDRe.MatchString(rotationID)) ||
		len(refreshToken) > 512 {
		return nil, identity.NewPairingError("invalid_request", 400)
	}
	statement := identity.RotationResolveStatement(s.Store.Origin, s.Store.SiteID, instanceID, rotationID, refreshToken)
	proof, err := s.proof(rawProof, TokenPath, &statement, "token", peer)
	if err != nil {
		return nil, err
	}
	defer func() { s.noteRefusal(retErr, proof, instanceID) }()
	if err := s.Store.ReserveProof(proof); err != nil {
		return nil, err
	}
	if err := s.Store.LimitRotationResolve(instanceID, proof.Thumbprint); err != nil {
		return nil, err
	}
	if rotationResolveBarrier != nil {
		rotationResolveBarrier()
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
			// Removed node: its registration is gone and the device key
			// that signed this proof is revoked.
			if s.deviceRevoked(c, "jkt", proof.Thumbprint) {
				soft = identity.NewPairingError(NodeRemovedCode, 401)
				return nil
			}
			soft = identity.NewPairingError("invalid_grant", 400)
			return nil
		}
		device, deviceSoft, hard := s.Store.SelfRecoveryDevice(c, reg.Str("device_id"), proof, now)
		if hard != nil {
			return hard
		}
		if deviceSoft != nil {
			soft = deviceSoft
			if deviceSoft.Code == "device_revoked" && !s.deviceRevoked(c, "id", reg.Str("device_id")) {
				// Expired, not revoked (licence lapsed): say so, so the
				// agent keeps its credentials and retries (2026-12-05).
				soft = identity.NewPairingError(DeviceExpiredCode, 401)
			}
			return nil
		}
		refuse := func(code string, status int) error {
			soft = identity.NewPairingError(code, status)
			return s.Store.AuditRotationResolveRefused(c, device)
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
		renewUntil := now + identity.RefreshTTL
		if snapshot.EntitlementEnd < renewUntil {
			renewUntil = snapshot.EntitlementEnd
		}
		var chainSoft *identity.PairingError
		result, chainSoft, err = s.Store.RotationResolveInTransaction(c, device, refreshToken, renewUntil, now)
		if err != nil {
			return err
		}
		if chainSoft != nil {
			result = nil
			return refuse(chainSoft.Code, chainSoft.Status)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if soft != nil {
		return nil, soft
	}
	return result, nil
}
