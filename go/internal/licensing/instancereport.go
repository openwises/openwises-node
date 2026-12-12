package licensing

import (
	"openwises/platform/internal/identity"
)

// InstanceWrite is the write a report endpoint performs inside the
// authorization transaction, for the authenticated owner/device.
type InstanceWrite func(c *identity.Conn, ownerID, deviceID string, now int64) error

// AuthorizeInstanceReport authenticates one instance-channel report on
// path exactly as Heartbeat does (DPoP proof bound to the access token
// and to origin+path, single-use proof, the license:heartbeat scope,
// the registration of instanceID held by that device and owner, and an
// active, unchanged license binding) and then runs write in the same
// writer transaction. It signs nothing and never touches the
// heartbeat sequence or last_issued_at (#8 offers; the online rule
// stays heartbeat-only).
func (s *InstanceService) AuthorizeInstanceReport(path, accessToken, rawProof, instanceID, peer string, write InstanceWrite) error {
	if err := s.Gate(); err != nil {
		return err
	}
	if instanceID == "" || len(instanceID) > 200 || write == nil {
		return identity.NewPairingError("invalid_request", 400)
	}
	proof, err := s.proof(rawProof, path, &accessToken, "resource", peer)
	if err != nil {
		return err
	}
	if err := s.Store.ReserveProof(proof); err != nil {
		return err
	}
	now := s.Store.Now()
	var soft *identity.PairingError
	err = s.Store.WithConn(func(c *identity.Conn) error {
		if err := c.BeginImmediate(); err != nil {
			return err
		}
		auth, authSoft, hardErr := s.Store.AuthorizeInTransaction(c, accessToken, proof, "license:heartbeat", false)
		if hardErr != nil {
			return hardErr
		}
		if authSoft != nil {
			soft = authSoft
			return nil
		}
		row, err := c.QueryRow("SELECT * FROM instance_registrations WHERE issuer=? AND site_id=? AND instance_id=? AND device_id=?",
			s.Store.Origin, s.Store.SiteID, instanceID, auth.DeviceID)
		if err != nil {
			return err
		}
		if row == nil || row.Str("owner_id") != auth.UserID || auth.Subject != row.Str("owner_id") {
			return identity.NewPairingError("binding_mismatch", 403)
		}
		snapshot, err := s.snapshot(c, instanceID, now, true)
		if err != nil {
			return err
		}
		b := snapshot.Binding
		if b.OwnerID != row.Str("owner_id") || b.OrderID != row.Str("order_id") ||
			b.LicenseID != row.Str("license_id") || snapshot.Revision < row.Int("binding_revision") {
			return identity.NewPairingError("binding_changed", 403)
		}
		return write(c, row.Str("owner_id"), auth.DeviceID, now)
	})
	if err != nil {
		return err
	}
	if soft != nil {
		return soft
	}
	return nil
}
