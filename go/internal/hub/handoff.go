package hub

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"regexp"

	"openwises/platform/internal/connectivity"
	"openwises/platform/internal/identity"
	"openwises/platform/internal/licensing"
)

// handoff.go ports instance_authorization_handoff.py (round 7):
// short-lived DPoP-bound delivery of an already owner-approved
// code. No new consent, code minting, credential scope or lifetime;
// the existing code row, account stamp, registration and PKCE
// exchange remain authoritative.

const AuthorizationResultPath = "/instance/v1/authorization-result"

var handoffUUIDRe = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// canonicalUUID mirrors Python's str(uuid.UUID(value)) == value:
// the lowercase canonical form only.
func canonicalUUID(value string) bool {
	if !handoffUUIDRe.MatchString(value) {
		return false
	}
	for _, r := range value {
		if r >= 'A' && r <= 'F' {
			return false
		}
	}
	return true
}

// Handoff is AuthorizationHandoff over the hub accounts and the
// concrete instance service (one canonical store, as the Python
// constructor requires; the hub assembly binds both to it).
type Handoff struct {
	A       Accounts
	Service *licensing.InstanceService
}

// Initialize creates the handoffs table.
func (h *Handoff) Initialize() error {
	_, err := h.A.DB().Exec(`CREATE TABLE IF NOT EXISTS instance_authorization_handoffs(
 request_id TEXT PRIMARY KEY,envelope TEXT NOT NULL,expires_at INTEGER NOT NULL)`)
	return err
}

type handoffParams struct {
	DPoPJKT   string `json:"dpop_jkt"`
	Challenge string `json:"challenge"`
	State     string `json:"state"`
}

// SaveApproved ports AuthorizationHandoff.save_approved. Internal
// only: result is the canonical confirm/recovery result map with
// exactly {code, device_id, state}.
func (h *Handoff) SaveApproved(requestID string, result map[string]any) error {
	code, ok1 := result["code"].(string)
	deviceID, ok2 := result["device_id"].(string)
	state, ok3 := result["state"].(string)
	if !canonicalUUID(requestID) || len(result) != 3 || !ok1 || !ok2 || !ok3 {
		return errors.New("Invalid handoff result")
	}
	now := h.A.Now()
	store := h.Service.Store
	return store.WithConn(func(c *identity.Conn) error {
		if err := c.BeginImmediate(); err != nil {
			return err
		}
		if err := store.RequireSiteAllowed(c); err != nil {
			return err
		}
		row, err := c.QueryRow(`SELECT * FROM instance_enrollments WHERE request_id=? AND issuer=? AND site_id=?`,
			requestID, store.Origin, store.SiteID)
		if err != nil {
			return err
		}
		if row == nil || row.Null("used_at") || !connectivity.SaveWindowOK(row.Int("used_at"), now) {
			return identity.ErrPermission
		}
		var params handoffParams
		if err := json.Unmarshal([]byte(row.Str("parameters")), &params); err != nil {
			return err
		}
		snapshot, err := h.Service.Snapshot(c, row.Str("instance_id"), now, true)
		if err != nil {
			return err
		}
		device, err := store.DeviceRow(c, deviceID)
		if err != nil {
			return err
		}
		digest, err := store.Digest(code)
		if err != nil {
			return err
		}
		codeRow, err := c.QueryRow(store.SQL(`SELECT * FROM desktop_codes WHERE digest=?`), digest)
		if err != nil {
			return err
		}
		registration, err := registrationRow(c, store, row.Str("instance_id"))
		if err != nil {
			return err
		}
		b := snapshot.Binding
		if device == nil || codeRow == nil || !codeRow.Null("used_at") || codeRow.Int("expires_at") <= now ||
			registration == nil || registration.Str("device_id") != device.Str("id") ||
			codeRow.Str("device_id") != device.Str("id") ||
			registration.Str("owner_id") != b.OwnerID || registration.Str("order_id") != b.OrderID ||
			registration.Str("license_id") != b.LicenseID ||
			device.Str("jkt") != params.DPoPJKT || device.Str("user_id") != b.OwnerID ||
			codeRow.Str("challenge") != params.Challenge ||
			subtle.ConstantTimeCompare([]byte(params.State), []byte(state)) != 1 {
			return identity.ErrPermission
		}
		payload := map[string]any{
			"request_id": requestID, "device_id": device.Str("id"),
			"owner_id": b.OwnerID, "instance_id": row.Str("instance_id"),
			"jkt": params.DPoPJKT, "code": code, "state": state,
			"challenge": params.Challenge, "expires_at": codeRow.Int("expires_at"),
		}
		raw, err := json.Marshal(payload)
		if err != nil {
			return err
		}
		envelope, err := h.A.CipherEncrypt(raw)
		if err != nil {
			return err
		}
		if _, err := c.Exec(`DELETE FROM instance_authorization_handoffs WHERE expires_at<=?`, now); err != nil {
			return err
		}
		_, err = c.Exec(`INSERT INTO instance_authorization_handoffs VALUES(?,?,?)`,
			requestID, envelope, codeRow.Int("expires_at"))
		return err
	})
}

// Poll ports AuthorizationHandoff.poll.
func (h *Handoff) Poll(requestID, rawProof, peer string) (map[string]any, error) {
	if !canonicalUUID(requestID) {
		return nil, errors.New("Invalid request id")
	}
	now := h.A.Now()
	store := h.Service.Store
	proof, err := h.Service.ProofAs(rawProof, AuthorizationResultPath, nil, "authorize", peer)
	if err != nil {
		return nil, err
	}
	if err := store.ReserveProof(proof); err != nil {
		return nil, err
	}
	var out map[string]any
	err = store.WithConn(func(c *identity.Conn) error {
		if err := c.BeginImmediate(); err != nil {
			return err
		}
		if err := store.RequireSiteAllowed(c); err != nil {
			return err
		}
		row, err := c.QueryRow(`SELECT * FROM instance_authorization_handoffs WHERE request_id=?`, requestID)
		if err != nil {
			return err
		}
		if row == nil {
			pending, err := c.QueryRow(`SELECT * FROM instance_enrollments WHERE request_id=? AND issuer=? AND site_id=?`,
				requestID, store.Origin, store.SiteID)
			if err != nil {
				return err
			}
			if pending == nil || !pending.Null("used_at") || pending.Int("expires_at") <= now {
				return identity.ErrPermission
			}
			var params handoffParams
			if err := json.Unmarshal([]byte(pending.Str("parameters")), &params); err != nil {
				return err
			}
			if subtle.ConstantTimeCompare([]byte(params.DPoPJKT), []byte(proof.Thumbprint)) != 1 {
				return identity.ErrPermission
			}
			if _, err := h.Service.Snapshot(c, pending.Str("instance_id"), now, true); err != nil {
				return err
			}
			out = map[string]any{"status": "pending"}
			return nil
		}
		if row.Int("expires_at") <= now {
			return identity.ErrPermission
		}
		plain, err := h.A.CipherDecrypt(row.Str("envelope"))
		if err != nil {
			return err
		}
		parsed, err := connectivity.ParseOrderedJSON(plain)
		if err != nil {
			return identity.ErrPermission
		}
		record, ok := parsed.(*connectivity.Record)
		if !ok {
			return identity.ErrPermission
		}
		value, err := connectivity.ParseHandoffEnvelope(record)
		if err != nil {
			return identity.ErrPermission
		}
		if value.RequestID != requestID || value.ExpiresAt != row.Int("expires_at") ||
			subtle.ConstantTimeCompare([]byte(value.JKT), []byte(proof.Thumbprint)) != 1 {
			return identity.ErrPermission
		}
		snapshot, err := h.Service.Snapshot(c, value.InstanceID, now, true)
		if err != nil {
			return err
		}
		if err := snapshot.Binding.RequireOwner(value.OwnerID); err != nil {
			return err
		}
		device, err := store.DeviceRow(c, value.DeviceID)
		if err != nil {
			return err
		}
		account, err := store.LoadAccount(c, value.OwnerID)
		if err != nil {
			return err
		}
		registration, err := registrationRow(c, store, value.InstanceID)
		if err != nil {
			return err
		}
		b := snapshot.Binding
		if device == nil || !device.Null("revoked_at") || device.Int("expires_at") <= now ||
			device.Str("jkt") != value.JKT || device.Str("user_id") != value.OwnerID ||
			account == nil || !account.AvailableIdentity() ||
			subtle.ConstantTimeCompare([]byte(device.Str("stamp")), []byte(account.PasswordStamp)) != 1 ||
			registration == nil || registration.Str("device_id") != device.Str("id") ||
			registration.Str("owner_id") != b.OwnerID || registration.Str("order_id") != b.OrderID ||
			registration.Str("license_id") != b.LicenseID {
			return identity.ErrPermission
		}
		digest, err := store.Digest(value.Code)
		if err != nil {
			return err
		}
		codeRow, err := c.QueryRow(store.SQL(`SELECT * FROM desktop_codes WHERE digest=?`), digest)
		if err != nil {
			return err
		}
		if codeRow == nil || codeRow.Str("device_id") != device.Str("id") ||
			codeRow.Str("challenge") != value.Challenge ||
			codeRow.Int("expires_at") != value.ExpiresAt || codeRow.Int("expires_at") <= now {
			return identity.ErrPermission
		}
		if !codeRow.Null("used_at") {
			out = map[string]any{"status": "completed"}
			return nil
		}
		out = map[string]any{"status": "approved", "code": value.Code, "state": value.State}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}
