package hub

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"strconv"
	"strings"

	"openwises/platform/internal/connectivity"
	"openwises/platform/internal/identity"
	"openwises/platform/internal/licensing"
)

// TunnelBroker ports instance_tunnels.TunnelBroker: per-instance
// connector delivery through the existing DPoP identity. The provider
// is explicitly injected; ciphertext uses the existing portal cipher
// boundary, with context inside it.

const ConnectorPath = "/instance/v1/connector"

var localOriginRe = regexp.MustCompile(`^http://127\.0\.0\.1:[1-9][0-9]{3,4}$`)

// Python validates the connector token with {16,8192}; Go's RE2 caps
// repeat counts at 1000, so the alphabet is matched by regex and the
// length bounds are checked in code (validConnectorToken).
var connectorTokenRe = regexp.MustCompile(`^[A-Za-z0-9_+/=-]+$`)

func validConnectorToken(v string) bool {
	return len(v) >= 16 && len(v) <= 8192 && connectorTokenRe.MatchString(v)
}

var uuidRe = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// ConnectorProvider is the injected tunnel provider port.
type ConnectorProvider interface {
	Ensure(allocation, hostname, deviceID, localOrigin, operation string) (map[string]any, error)
	Disable(allocation string) error
	TimeoutSeconds() float64
}

type TunnelBroker struct {
	Service     Service
	A           Accounts
	Reports     *NetworkReports
	Provider    ConnectorProvider
	LocalOrigin string
	Enabled     bool
}

// NewTunnelBroker validates the composition exactly as Python:
// canonical owner context, fixed local endpoint, bounded provider.
func NewTunnelBroker(service Service, accounts Accounts, reports *NetworkReports, provider ConnectorProvider, localOrigin string, enabled bool) (*TunnelBroker, error) {
	if reports == nil || reports.Service != service {
		return nil, errors.New("Canonical tunnel owner context required")
	}
	storeDB, err := service.Store().DB()
	if err != nil {
		return nil, err
	}
	accountsDB := accounts.DB()
	if storeDB != accountsDB {
		defer storeDB.Close()
	}
	if !sameDatabase(storeDB, accountsDB) {
		return nil, errors.New("Canonical tunnel owner context required")
	}
	if localOrigin == "" {
		localOrigin = "http://127.0.0.1:8765"
	}
	if !localOriginRe.MatchString(localOrigin) {
		return nil, errors.New("Fixed local application endpoint required")
	}
	port, _ := strconv.Atoi(localOrigin[strings.LastIndex(localOrigin, ":")+1:])
	if port > 65535 {
		return nil, errors.New("Fixed local application endpoint required")
	}
	b := &TunnelBroker{Service: service, A: accounts, Reports: reports, Provider: provider, LocalOrigin: localOrigin, Enabled: enabled}
	if enabled {
		if provider == nil || !(provider.TimeoutSeconds() > 0 && provider.TimeoutSeconds() <= 3) {
			return nil, errors.New("Bounded tunnel provider required")
		}
	}
	return b, nil
}

// Initialize creates the delivery table.
func (b *TunnelBroker) Initialize() error {
	_, err := b.A.DB().Exec(`CREATE TABLE IF NOT EXISTS instance_connector_delivery(
            instance_id TEXT PRIMARY KEY,owner_id TEXT NOT NULL,device_id TEXT NOT NULL,
            hostname TEXT NOT NULL,tunnel_id TEXT NOT NULL,envelope TEXT NOT NULL,
            usable INTEGER NOT NULL,updated_at INTEGER NOT NULL)`)
	return err
}

// Allocation ports TunnelBroker.allocation.
func (b *TunnelBroker) Allocation(instanceID string) string {
	store := b.Service.Store()
	sum := sha256.Sum256([]byte(canonicalJSON([]string{store.Origin, store.SiteID, instanceID})))
	return hex.EncodeToString(sum[:])
}

func (b *TunnelBroker) context(c *identity.Conn, instanceID string, owner *string) (*licensing.AuthoritySnapshot, *identity.Row, error) {
	store := b.Service.Store()
	snapshot, err := b.Service.Snapshot(c, instanceID, b.A.Now(), false)
	if err != nil {
		return nil, nil, err
	}
	if owner != nil {
		if err := snapshot.Binding.RequireOwner(*owner); err != nil {
			return nil, nil, err
		}
	}
	row, err := registrationRow(c, store, instanceID)
	if err != nil {
		return nil, nil, err
	}
	policy, err := c.QueryRow(`SELECT * FROM instance_network_policy WHERE instance_id=?`, instanceID)
	if err != nil {
		return nil, nil, err
	}
	if policy == nil && row != nil {
		// 「确认绑定」 gave network consent in the same click (pending
		// until the device is activated; Kris 11-22).
		if applied, err := applyPendingConsent(c, store, instanceID, snapshot.Binding.OwnerID, row.Str("device_id"), b.A.Now()); err != nil {
			return nil, nil, err
		} else if applied {
			if policy, err = c.QueryRow(`SELECT * FROM instance_network_policy WHERE instance_id=?`, instanceID); err != nil {
				return nil, nil, err
			}
		}
	}
	if row == nil || policy == nil || policy.Int("allowed") == 0 ||
		policy.Str("owner_id") != snapshot.Binding.OwnerID || policy.Str("device_id") != row.Str("device_id") {
		return nil, nil, pairing("network_consent_required", 403)
	}
	return snapshot, row, nil
}

// Ensure ports TunnelBroker.ensure (the connectivity TunnelPort).
func (b *TunnelBroker) Ensure(row map[string]any, operation string) (map[string]any, error) {
	if !b.Enabled {
		return nil, pairing("not_found", 404)
	}
	instanceID, _ := row["instance_id"].(string)
	ownerID, _ := row["owner_id"].(string)
	hostname, _ := row["hostname"].(string)
	store := b.Service.Store()
	var registration *identity.Row
	var snapshot *licensing.AuthoritySnapshot
	var thumbprint string
	err := store.WithConn(func(c *identity.Conn) error {
		var err error
		snapshot, registration, err = b.context(c, instanceID, &ownerID)
		if err != nil {
			return err
		}
		device, err := store.DeviceRow(c, registration.Str("device_id"))
		if err != nil {
			return err
		}
		if device == nil || !device.Null("revoked_at") {
			return pairing("device_revoked", 403)
		}
		thumbprint = device.Str("jkt")
		return nil
	})
	if err != nil {
		return nil, connectivity.MarkTunnelAuthorityRefusal(err)
	}
	result, err := b.Provider.Ensure(b.Allocation(instanceID), hostname, registration.Str("device_id"), b.LocalOrigin, operation)
	if err != nil {
		// Provider errors are never authority refusals: keep them
		// below a private wrapper so no provider value (even one
		// shaped like a marked refusal) is a direct cause.
		return nil, &providerEnsureError{err: err}
	}
	connected, isBool := result["connected"].(bool)
	tunnelID, _ := result["tunnel_id"].(string)
	resHostname, _ := result["hostname"].(string)
	tokenValue, _ := result["token"].(string)
	if len(result) != 4 || !isBool || resHostname != hostname ||
		!uuidRe.MatchString(tunnelID) || !validConnectorToken(tokenValue) {
		return nil, errors.New("Invalid scoped connector response")
	}
	value := map[string]any{
		"instance_id": instanceID, "owner_id": snapshot.Binding.OwnerID,
		"device_id": registration.Str("device_id"), "hostname": hostname,
		"tunnel_id": tunnelID, "token": tokenValue, "dpop_jkt": thumbprint,
	}
	// Marshal in Python's dict insertion order.
	envelopeJSON := canonicalOrderedJSON([]string{"instance_id", "owner_id", "device_id", "hostname", "tunnel_id", "token", "dpop_jkt"}, value)
	err = store.WithConn(func(c *identity.Conn) error {
		if err := c.BeginImmediate(); err != nil {
			return err
		}
		current, currentReg, err := b.context(c, instanceID, &ownerID)
		if err != nil {
			return err
		}
		if !snapshotEqual(current, snapshot) || currentReg.Str("device_id") != registration.Str("device_id") {
			return pairing("binding_changed", 403)
		}
		old, err := c.QueryRow(`SELECT * FROM instance_connector_delivery WHERE instance_id=?`, instanceID)
		if err != nil {
			return err
		}
		// The one allowed hostname change is the node's move to its ows name.
		if old != nil && (old.Str("owner_id") != snapshot.Binding.OwnerID ||
			(old.Str("hostname") != hostname && !connectivity.HostnameMove(old.Str("hostname"), hostname, hostZone(hostname))) ||
			old.Int("updated_at") > b.A.Now()) {
			return pairing("binding_changed", 403)
		}
		envelope, err := b.A.CipherEncrypt([]byte(envelopeJSON))
		if err != nil {
			return err
		}
		_, err = c.Exec(`INSERT INTO instance_connector_delivery VALUES(?,?,?,?,?,?,1,?)
                ON CONFLICT(instance_id) DO UPDATE SET device_id=excluded.device_id,hostname=excluded.hostname,tunnel_id=excluded.tunnel_id,
                envelope=excluded.envelope,usable=1,updated_at=excluded.updated_at`,
			instanceID, snapshot.Binding.OwnerID, registration.Str("device_id"), hostname, tunnelID, envelope, b.A.Now())
		return err
	})
	if err != nil {
		return nil, connectivity.MarkTunnelAuthorityRefusal(err)
	}
	return map[string]any{"ready": connected}, nil
}

// providerEnsureError isolates a Provider.Ensure failure (CW02): same
// text, and it unwraps to the provider error.
type providerEnsureError struct{ err error }

func (e *providerEnsureError) Error() string { return e.err.Error() }
func (e *providerEnsureError) Unwrap() error { return e.err }

func snapshotEqual(a, b *licensing.AuthoritySnapshot) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.Binding == b.Binding && a.Revision == b.Revision &&
		a.EntitlementEnd == b.EntitlementEnd && a.Status == b.Status
}

// canonicalOrderedJSON renders a flat string map in the given key
// order (Python json.dumps of an insertion-ordered dict).
func canonicalOrderedJSON(keys []string, values map[string]any) string {
	var sb strings.Builder
	sb.WriteByte('{')
	for i, k := range keys {
		if i > 0 {
			sb.WriteByte(',')
		}
		writeCanonicalString(&sb, k)
		sb.WriteByte(':')
		writeCanonical(&sb, values[k])
	}
	sb.WriteByte('}')
	return sb.String()
}

// Suspend ports TunnelBroker.suspend.
func (b *TunnelBroker) Suspend(instanceID, owner string) error {
	if !b.Enabled {
		return nil
	}
	if err := b.Provider.Disable(b.Allocation(instanceID)); err != nil {
		return err
	}
	b.resetIDE(instanceID)
	_, err := b.A.DB().Exec(`UPDATE instance_connector_delivery SET usable=0 WHERE instance_id=? AND owner_id=?`,
		instanceID, owner)
	return err
}

// Usable ports TunnelBroker.usable: the read-only delivery check for
// the publication shortcut.
func (b *TunnelBroker) Usable(instanceID, hostname string) bool {
	var usable int64
	var stored string
	err := b.A.DB().QueryRow(`SELECT usable,hostname FROM instance_connector_delivery WHERE instance_id=?`,
		instanceID).Scan(&usable, &stored)
	if err != nil {
		return false
	}
	// Strict on purpose: after a hostname move the delivery still names the
	// old hostname, so the node is not steady and the scheduler re-runs the
	// tunnel step, which re-issues the delivery with the new name.
	return usableMatch(usable, stored, hostname)
}

func usableMatch(usable int64, stored, hostname string) bool {
	return usable != 0 && stored == hostname
}

// hostZone is the zone part of a node hostname (after its first label).
func hostZone(hostname string) string {
	if i := strings.Index(hostname, "."); i >= 0 {
		return hostname[i+1:]
	}
	return ""
}

// Fetch ports TunnelBroker.fetch.
func (b *TunnelBroker) Fetch(body map[string]any, accessToken, rawProof, peer string) (map[string]any, error) {
	if !b.Enabled {
		return nil, pairing("not_found", 404)
	}
	instanceID, isStr := body["instance_id"].(string)
	if len(body) != 1 || !isStr {
		return nil, pairing("invalid_request", 400)
	}
	proof, err := b.Service.Proof(rawProof, ConnectorPath, &accessToken, peer)
	if err != nil {
		return nil, err
	}
	store := b.Service.Store()
	if err := store.ReserveProof(proof); err != nil {
		return nil, err
	}
	var result map[string]any
	var authErr *identity.PairingError
	err = store.WithConn(func(c *identity.Conn) error {
		if err := c.BeginImmediate(); err != nil {
			return err
		}
		auth, perr, err := store.AuthorizeInTransaction(c, accessToken, proof, "license:heartbeat", false)
		if err != nil {
			return err
		}
		if perr != nil {
			authErr = perr
			return nil
		}
		ownerID, _ := auth.UserID.(string)
		_, registration, err := b.context(c, instanceID, &ownerID)
		if err != nil {
			return err
		}
		if registration.Str("device_id") != auth.DeviceID {
			return pairing("binding_mismatch", 403)
		}
		row, err := c.QueryRow(`SELECT * FROM instance_connector_delivery WHERE instance_id=?`, instanceID)
		if err != nil {
			return err
		}
		if row == nil || row.Int("usable") == 0 || row.Str("device_id") != auth.DeviceID {
			return pairing("connector_pending", 409)
		}
		plain, err := b.A.CipherDecrypt(row.Str("envelope"))
		if err != nil {
			return err
		}
		var value map[string]any
		if err := json.Unmarshal(plain, &value); err != nil {
			return err
		}
		device, err := store.DeviceRow(c, auth.DeviceID)
		if err != nil {
			return err
		}
		if device == nil {
			return pairing("binding_mismatch", 403)
		}
		if value["owner_id"] != auth.UserID || value["device_id"] != auth.DeviceID ||
			value["instance_id"] != instanceID || value["hostname"] != row.Str("hostname") ||
			value["tunnel_id"] != row.Str("tunnel_id") || value["dpop_jkt"] != device.Str("jkt") {
			return pairing("binding_mismatch", 403)
		}
		result = map[string]any{
			"instance_id": value["instance_id"], "hostname": value["hostname"],
			"tunnel_id": value["tunnel_id"], "token": value["token"], "dpop_jkt": value["dpop_jkt"],
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if authErr != nil {
		return nil, authErr
	}
	return result, nil
}

// applyPendingConsent turns the owner's consent recorded at 「确认绑定」
// into the network policy once the device is activated (same effect as
// NetworkReports.Consent with allowed=true). Reports whether it did.
func applyPendingConsent(c *identity.Conn, store *identity.Store, instanceID, owner, deviceID string, now int64) (bool, error) {
	pending, err := c.QueryRow(`SELECT owner_id FROM instance_network_consent_pending WHERE instance_id=?`, instanceID)
	if err != nil || pending == nil || pending.Str("owner_id") != owner {
		return false, nil
	}
	device, err := store.DeviceRow(c, deviceID)
	if err != nil {
		return false, err
	}
	if device == nil || !device.Null("revoked_at") || device.Null("activated_at") || device.Int("expires_at") <= now {
		return false, nil
	}
	if _, err := c.Exec(`INSERT INTO instance_network_policy VALUES(?,?,?,1,?) ON CONFLICT(instance_id) DO NOTHING`, instanceID, owner, deviceID, now); err != nil {
		return false, err
	}
	if _, err := c.Exec(`UPDATE instance_network_queue SET published_sequence=0,published_digest='',
            next_at=CASE WHEN queue_state='ready' THEN 0 ELSE next_at END,
            queue_revision=queue_revision+1 WHERE instance_id=?`, instanceID); err != nil {
		return false, err
	}
	if _, err := c.Exec(`DELETE FROM instance_network_consent_pending WHERE instance_id=?`, instanceID); err != nil {
		return false, err
	}
	return true, store.Audit(c, "network_consent", deviceID, owner)
}
