package hub

import (
	"encoding/json"
	"strings"

	"openwises/platform/internal/identity"
)

// InstanceRecovery ports instance_lifecycle.InstanceRecovery: it
// replaces a still-authorized instance grant only after fresh owner
// consent. Binding, entitlement, directory hostname and heartbeat
// sequence are retained; explicitly revoked authority/device is never
// silently restored.
type InstanceRecovery struct {
	Service Service
}

func NewInstanceRecovery(service Service) *InstanceRecovery {
	return &InstanceRecovery{Service: service}
}

// Confirm ports InstanceRecovery.confirm.
func (r *InstanceRecovery) Confirm(handle, origin, csrf, requestID string) (*identity.IssueResult, error) {
	service := r.Service
	owner, err := service.Owner(handle, origin, csrf)
	if err != nil {
		return nil, err
	}
	// Canonical preview validates UUID, pending TTL and immutable
	// owner binding.
	if _, err := service.Preview(handle, origin, csrf, requestID); err != nil {
		return nil, err
	}
	return r.confirm(owner, requestID)
}

// confirm is the recovery transaction for owner (the owner page's
// Confirm, and -16 ReattachFor).
func (r *InstanceRecovery) confirm(owner, requestID string) (*identity.IssueResult, error) {
	store := r.Service.Store()
	now := store.Now()
	service := r.Service
	var result *identity.IssueResult
	err := store.WithConn(func(c *identity.Conn) error {
		if err := c.BeginImmediate(); err != nil {
			return err
		}
		pending, err := c.QueryRow(`SELECT * FROM instance_enrollments WHERE request_id=? AND issuer=? AND site_id=?`,
			requestID, store.Origin, store.SiteID)
		if err != nil {
			return err
		}
		if pending == nil || !pending.Null("used_at") || pending.Int("expires_at") <= now {
			return pairing("invalid_grant", 400)
		}
		snapshot, err := service.Snapshot(c, pending.Str("instance_id"), now, false)
		if err != nil {
			return err
		}
		if err := snapshot.Binding.RequireOwner(owner); err != nil {
			return err
		}
		registration, err := registrationRow(c, store, pending.Str("instance_id"))
		if err != nil {
			return err
		}
		b := snapshot.Binding
		if registration == nil || registration.Str("owner_id") != b.OwnerID ||
			registration.Str("order_id") != b.OrderID || registration.Str("license_id") != b.LicenseID {
			return pairing("binding_mismatch", 403)
		}
		old, err := store.DeviceRow(c, registration.Str("device_id"))
		if err != nil {
			return err
		}
		if old == nil || !old.Null("revoked_at") {
			return pairing("device_revoked", 403)
		}
		var params map[string]any
		if err := json.Unmarshal([]byte(pending.Str("parameters")), &params); err != nil {
			return err
		}
		var scopes []string
		if rawScopes, ok := params["scopes"].([]any); ok {
			for _, s := range rawScopes {
				if str, ok := s.(string); ok {
					scopes = append(scopes, str)
				}
			}
		}
		parameters := map[string]any{
			"client_id":             params["client_id"],
			"redirect_uri":          params["redirect_uri"],
			"code_challenge_method": "S256",
			"code_challenge":        params["challenge"],
			"state":                 params["state"],
			"dpop_jkt":              params["dpop_jkt"],
			"scope":                 strings.Join(scopes, " "),
		}
		issued, err := store.IssueInTransaction(c, owner, parameters, requestID)
		if err != nil {
			return err
		}
		result = issued
		if _, err := c.Exec(store.SQL(`UPDATE desktop_devices SET revoked_at=? WHERE id=? AND user_id=?`),
			now, registration.Str("device_id"), owner); err != nil {
			return err
		}
		if _, err := c.Exec(`UPDATE instance_registrations SET device_id=?,binding_revision=?
                WHERE issuer=? AND site_id=? AND instance_id=?`,
			issued.DeviceID, snapshot.Revision, store.Origin, store.SiteID, b.InstanceID); err != nil {
			return err
		}
		carried, err := carryNetworkConsent(c, b.InstanceID, owner, registration.Str("device_id"), issued.DeviceID, now)
		if err != nil {
			return err
		}
		if carried {
			if err := store.Audit(c, "network_consent_carried", issued.DeviceID, owner); err != nil {
				return err
			}
		}
		if _, err := c.Exec(`UPDATE instance_enrollments SET used_at=? WHERE request_id=?`,
			now, requestID); err != nil {
			return err
		}
		return store.Audit(c, "instance_recovered", issued.DeviceID, owner)
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

// carryNetworkConsent moves the owner's standing automatic-network
// consent from the replaced device to the recovered one, inside the
// recovery transaction.
//
// The network policy row pins the device it was granted for, and both
// NetworkReports.Submit and TunnelBroker.context refuse a report or
// connector fetch whose device differs (network_consent_required). A
// recovery replaces the registration's device, so without this carry
// every recovered instance silently stopped reporting: its queue row
// went stale, the scheduler suspended it (freshness_invalid) and, once
// the provider credential worked, withdrew its tunnel ingress (Hanoi
// pilot outage 2026-11-11 after the 11-08 recovery).
//
// Only an allowed policy of the same owner that was bound to exactly
// the replaced device is carried: a withdrawn consent stays withdrawn,
// a row of another owner or device is left untouched, and a row
// stamped in the future (clock rollback) is not overwritten. The queue
// is reset exactly as Consent resets it so the next report republishes.
// Returns whether a policy row was carried.
func carryNetworkConsent(c *identity.Conn, instanceID, owner, oldDevice, newDevice string, now int64) (bool, error) {
	if oldDevice == "" || newDevice == "" || oldDevice == newDevice {
		return false, nil
	}
	tables, err := c.Query(`SELECT name FROM sqlite_master WHERE type='table' AND name IN (?,?)`,
		"instance_network_policy", "instance_network_queue")
	if err != nil {
		return false, err
	}
	if len(tables) != 2 {
		// No network-reports schema in this store: nothing to carry.
		return false, nil
	}
	n, err := c.Exec(`UPDATE instance_network_policy SET device_id=?,updated_at=?
                WHERE instance_id=? AND owner_id=? AND device_id=? AND allowed=1 AND updated_at<=?`,
		newDevice, now, instanceID, owner, oldDevice, now)
	if err != nil {
		return false, err
	}
	if n == 0 {
		return false, nil
	}
	if _, err := c.Exec(`UPDATE instance_network_queue SET published_sequence=0,published_digest='',next_at=0 WHERE instance_id=?`,
		instanceID); err != nil {
		return false, err
	}
	return true, nil
}
