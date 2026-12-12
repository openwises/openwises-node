// selfrecovery.go: #26 instance self-recovery (docs/agent-self-recovery.md).
//
// An instance whose access/refresh chain is broken (rotation failed or
// ambiguous, the new pair was never stored) but which still holds its
// registered, non-revoked device key may obtain a fresh pair WITHOUT the
// owner by proving possession of that key. The proof is an ordinary
// strict DPoP proof for the token endpoint (server nonce, reserved jti,
// iat window) whose ath claim is the SHA-256 of the canonical
// SelfRecoveryStatement, so the signature covers the instance id and the
// heartbeat watermark (sequence, receipt id) the instance claims.
//
// Self-recovery never binds a new key, never touches the registration's
// device/binding columns, never un-revokes anything and never runs DDL.
// A revoked, expired, never-activated or differently keyed device is
// refused; those cases stay with the owner recovery path.
package identity

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strconv"
)

// SelfRecoveryGrantType is the token-endpoint grant_type of a
// self-recovery request.
const SelfRecoveryGrantType = "instance_self_recovery"

// Self-recovery limits (per instance id and device key thumbprint).
// The window is the rate-limit table's own prune horizon (Store.Limit
// deletes windows older than 3600 s), so a bucket never outlives it.
const (
	SelfRecoveryWindow = int64(3600)
	SelfRecoveryMax    = int64(3)
)

const selfRecoveryDomain = "openwises.instance.self-recovery.v1:"

// SelfRecoveryStatement is the canonical statement a self-recovery
// proof signs (through its ath claim). JSON-array framing keeps the
// fields unambiguous whatever characters they contain. receiptID is ""
// when the instance never accepted a receipt.
func SelfRecoveryStatement(origin, siteID, instanceID string, sequence int64, receiptID string) string {
	return selfRecoveryDomain + pyCompactArray(origin, siteID, instanceID,
		strconv.FormatInt(sequence, 10), receiptID)
}

// LimitSelfRecovery counts one verified self-recovery attempt for an
// instance/key pair in its own committed transaction (like Limit), at
// most SelfRecoveryMax per SelfRecoveryWindow. Only the HMAC bucket is
// stored, never the instance id or thumbprint.
func (s *Store) LimitSelfRecovery(instanceID, thumbprint string) error {
	if s.profile != InstanceProfile {
		return errors.New("Instance profile required")
	}
	now := s.Now()
	mac := hmac.New(sha256.New, s.RateKey)
	mac.Write([]byte(pyCompactArray(s.Origin, s.SiteID, "self_recovery", instanceID, thumbprint)))
	bucket := hex.EncodeToString(mac.Sum(nil))
	return s.WithConn(func(c *Conn) error {
		if err := c.BeginImmediate(); err != nil {
			return err
		}
		if _, err := c.Exec(s.SQL(`DELETE FROM desktop_rate_limits WHERE "window"<?`), now-SelfRecoveryWindow); err != nil {
			return err
		}
		row, err := c.QueryRow(s.SQL("SELECT * FROM desktop_rate_limits WHERE bucket=?"), bucket)
		if err != nil {
			return err
		}
		if row != nil && now-row.Int("window") < SelfRecoveryWindow {
			if row.Int("count") >= SelfRecoveryMax {
				return pairingError("slow_down", 429)
			}
			_, err = c.Exec(s.SQL("UPDATE desktop_rate_limits SET count=count+1 WHERE bucket=?"), bucket)
			return err
		}
		_, err = c.Exec(s.SQL(`INSERT INTO desktop_rate_limits VALUES(?,?,1) ON CONFLICT(bucket) DO UPDATE SET "window"=excluded."window", count=1`),
			bucket, now)
		return err
	})
}

// SelfRecoveryDevice is the key gate, inside the caller's writer
// transaction. Order matters: nothing about the device's state is
// revealed before the key matches.
//
//   - no device, a different key, or a device that never completed its
//     code exchange: invalid_grant, nothing changes (a foreign key must
//     never be able to revoke or probe the registered device);
//   - revoked or expired device: device_revoked (owner path);
//   - account no longer matching the device: live() revokes it durably,
//     exactly as on refresh/authorize, and the open rotation ops close.
//
// Soft refusals are returned as the second value so the caller commits
// their side effects.
func (s *Store) SelfRecoveryDevice(c *Conn, deviceID string, proof *Proof, now int64) (*Row, *PairingError, error) {
	if !c.InTransaction() {
		return nil, nil, errors.New("Self-recovery transaction required")
	}
	if s.profile != InstanceProfile || proof == nil {
		return nil, nil, errors.New("Instance self-recovery requires the instance profile")
	}
	device, err := s.device(c, deviceID)
	if err != nil {
		return nil, nil, err
	}
	if device == nil || !constTimeEqual(device.Str("jkt"), proof.Thumbprint) || device.Null("activated_at") {
		return nil, errInvalidGrant(), nil
	}
	if _, soft, hard := s.live(c, device, proof, now); hard != nil || soft != nil {
		if hard != nil {
			return nil, nil, hard
		}
		if soft.Code == "device_revoked" {
			if err := s.closeDeviceOps(c, device.Str("id"), "revoked", now); err != nil {
				return nil, nil, err
			}
		}
		return nil, soft, nil
	}
	return device, nil, nil
}

// SelfRecoverInTransaction re-issues the device's pair after the caller
// passed every gate (SelfRecoveryDevice, authority snapshot, binding,
// heartbeat watermark). In the caller's writer transaction:
//
//  1. every open rotation op of the device is CLOSED (reason
//     self_recovered), which DELETEs its generation rows;
//  2. every remaining refresh token of the device is marked used and
//     every live access token expires now: the whole old chain is
//     retired, there is no old-access grace, and a later presentation of
//     any old refresh is a replay that revokes the device (family
//     revocation is unchanged);
//  3. the device lifetime is renewed to renewUntil (the same bound as
//     the instance refresh: entitlement end, at most RefreshTTL);
//  4. a fresh access/refresh pair is minted and audited
//     "self_recovered" (instance.self_recovered in the hub audit sink).
func (s *Store) SelfRecoverInTransaction(c *Conn, device *Row, renewUntil, now int64) (*TokenResult, error) {
	if !c.InTransaction() {
		return nil, errors.New("Self-recovery transaction required")
	}
	if s.profile != InstanceProfile || device == nil {
		return nil, errors.New("Instance self-recovery requires the instance profile")
	}
	if !(renewUntil > now && renewUntil <= now+RefreshTTL) {
		return nil, errors.New("Bounded instance-only renewal required")
	}
	id := device.Str("id")
	if err := s.closeDeviceOps(c, id, "self_recovered", now); err != nil {
		return nil, err
	}
	if _, err := c.Exec(s.SQL("UPDATE desktop_tokens SET used_at=? WHERE device_id=? AND kind='refresh' AND used_at IS NULL"), now, id); err != nil {
		return nil, err
	}
	if _, err := c.Exec(s.SQL("UPDATE desktop_tokens SET expires_at=? WHERE device_id=? AND kind='access' AND expires_at>?"), now, id, now); err != nil {
		return nil, err
	}
	if _, err := c.Exec(s.SQL("UPDATE desktop_devices SET expires_at=? WHERE id=?"), renewUntil, id); err != nil {
		return nil, err
	}
	device.vals["expires_at"] = renewUntil
	result, err := s.tokens(c, device, now)
	if err != nil {
		return nil, err
	}
	if err := s.Audit(c, "self_recovered", id, device.Any("user_id")); err != nil {
		return nil, err
	}
	return result, nil
}

// AuditSelfRecoveryRefused records a refusal that happened AFTER the key
// matched (the requester proved the registered key), so it is
// attributable to the device. Key mismatches are never audited per
// device: anyone can produce a valid proof with some other key.
func (s *Store) AuditSelfRecoveryRefused(c *Conn, device *Row) error {
	return s.Audit(c, "self_recovery_refused", device.Str("id"), device.Any("user_id"))
}
