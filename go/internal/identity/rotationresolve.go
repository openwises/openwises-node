// rotationresolve.go: crash-safe token rotation (docs/agent-rotation-resolve.md).
//
// A rotation that a crash, freeze or power loss interrupted leaves the
// agent with its persisted pending record: the device key and the OLD
// refresh token (and, in rotation_reconcile mode, the rotation id). The
// center may or may not have committed the rotation. The agent cannot
// tell, and a plain refresh replay of a consumed refresh revokes the
// device (family revocation). Rotation resolve answers the question
// without the owner:
//
//   - the requester proves the registered device key (strict DPoP on the
//     token endpoint, ath over RotationResolveStatement, which binds the
//     instance, rotation id and old refresh token to the signature);
//   - the old refresh token must belong to that device and must be the
//     last point of the chain the device reached: either still unused
//     (the center never committed), or used by the interrupted rotation
//     with no refresh of the device used after it (the new pair was
//     minted but never used). A copy that is older than the chain the
//     device already used is refused (rotation_stale) and nothing
//     changes;
//   - on success the still-ISSUED rotation ops close, the open chain is retired (unused refreshes marked used
//     at the SAME instant as the old refresh, so a retry of the same
//     resolve still qualifies, while any later real refresh makes the old
//     copy stale), live access expires, and a fresh pair is minted.
//
// An empty refresh token resolves an interrupted code exchange (phase
// exchanging): the device must be activated and no refresh of it may
// have been used after its activation.
//
// Like self-recovery it never binds a key, never un-revokes and never
// touches the registration columns or runs DDL.
package identity

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
)

// RotationResolveGrantType is the token-endpoint grant_type of a
// rotation resolve request.
const RotationResolveGrantType = "instance_rotation_resolve"

// Rotation resolve limits per instance id and device key thumbprint
// (own bucket, independent of self-recovery).
const (
	RotationResolveWindow = int64(3600)
	RotationResolveMax    = int64(6)
)

const rotationResolveDomain = "openwises.instance.rotation-resolve.v1:"

// RotationResolveStatement is the canonical statement a resolve proof
// signs through its ath claim. rotationID and refreshToken are "" when
// absent (legacy rotation / interrupted exchange).
func RotationResolveStatement(origin, siteID, instanceID, rotationID, refreshToken string) string {
	return rotationResolveDomain + pyCompactArray(origin, siteID, instanceID, rotationID, refreshToken)
}

// errRotationStale: the presented chain point is older than what the
// device already used (a stale copy of the state directory).
func errRotationStale() *PairingError { return &PairingError{Code: "rotation_stale", Status: 409} }

// LimitRotationResolve counts one verified resolve attempt for an
// instance/key pair in its own committed transaction, at most
// RotationResolveMax per RotationResolveWindow. Only the HMAC bucket is
// stored.
func (s *Store) LimitRotationResolve(instanceID, thumbprint string) error {
	if s.profile != InstanceProfile {
		return errors.New("Instance profile required")
	}
	now := s.Now()
	mac := hmac.New(sha256.New, s.RateKey)
	mac.Write([]byte(pyCompactArray(s.Origin, s.SiteID, "rotation_resolve", instanceID, thumbprint)))
	bucket := hex.EncodeToString(mac.Sum(nil))
	return s.WithConn(func(c *Conn) error {
		if err := c.BeginImmediate(); err != nil {
			return err
		}
		if _, err := c.Exec(s.SQL(`DELETE FROM desktop_rate_limits WHERE "window"<?`), now-RotationResolveWindow); err != nil {
			return err
		}
		row, err := c.QueryRow(s.SQL("SELECT * FROM desktop_rate_limits WHERE bucket=?"), bucket)
		if err != nil {
			return err
		}
		if row != nil && now-row.Int("window") < RotationResolveWindow {
			if row.Int("count") >= RotationResolveMax {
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

// RotationResolveInTransaction runs the chain-point check and, when it
// passes, re-issues the device's pair. The caller passed SelfRecoveryDevice
// (key, activation, liveness) and the binding gates in the same writer
// transaction. A soft refusal (rotation_stale) changes nothing.
func (s *Store) RotationResolveInTransaction(c *Conn, device *Row, refreshToken string, renewUntil, now int64) (*TokenResult, *PairingError, error) {
	if !c.InTransaction() {
		return nil, nil, errors.New("Rotation resolve transaction required")
	}
	if s.profile != InstanceProfile || device == nil {
		return nil, nil, errors.New("Rotation resolve requires the instance profile")
	}
	if !(renewUntil > now && renewUntil <= now+RefreshTTL) {
		return nil, nil, errors.New("Bounded instance-only renewal required")
	}
	id := device.Str("id")
	// mark is the instant of the chain point the requester holds; every
	// retired refresh is stamped with it, so a retry of the same resolve
	// still finds nothing used after it.
	var mark int64
	if refreshToken != "" {
		digest, err := s.Digest(refreshToken)
		if err != nil {
			return nil, nil, err
		}
		row, err := c.QueryRow(s.SQL("SELECT * FROM desktop_tokens WHERE digest=? AND kind='refresh'"), digest)
		if err != nil {
			return nil, nil, err
		}
		if row == nil || !constTimeEqual(row.Str("device_id"), id) {
			return nil, errRotationStale(), nil
		}
		if row.Null("used_at") {
			mark = now
		} else {
			mark = row.Int("used_at")
		}
	} else {
		if device.Null("activated_at") {
			return nil, errInvalidGrant(), nil
		}
		mark = device.Int("activated_at")
	}
	later, err := c.QueryRow(s.SQL("SELECT count(*) AS n FROM desktop_tokens WHERE device_id=? AND kind='refresh' AND used_at IS NOT NULL AND used_at>?"), id, mark)
	if err != nil {
		return nil, nil, err
	}
	if later != nil && later.Int("n") > 0 {
		return nil, errRotationStale(), nil
	}
	if err := s.closeIssuedOps(c, id, "rotation_resolved", now); err != nil {
		return nil, nil, err
	}
	if _, err := c.Exec(s.SQL("UPDATE desktop_tokens SET used_at=? WHERE device_id=? AND kind='refresh' AND used_at IS NULL"), mark, id); err != nil {
		return nil, nil, err
	}
	if _, err := c.Exec(s.SQL("UPDATE desktop_tokens SET expires_at=? WHERE device_id=? AND kind='access' AND expires_at>?"), now, id, now); err != nil {
		return nil, nil, err
	}
	if _, err := c.Exec(s.SQL("UPDATE desktop_devices SET expires_at=? WHERE id=?"), renewUntil, id); err != nil {
		return nil, nil, err
	}
	device.vals["expires_at"] = renewUntil
	result, err := s.tokens(c, device, now)
	if err != nil {
		return nil, nil, err
	}
	if err := s.Audit(c, "rotation_resolved", id, device.Any("user_id")); err != nil {
		return nil, nil, err
	}
	return result, nil, nil
}

// closeIssuedOps closes the device's still-ISSUED rotation ops (their
// minted, never-confirmed generations are deleted). CONFIRMED ops stay:
// their generation rows hold the chain point a resolve retry presents.
func (s *Store) closeIssuedOps(c *Conn, deviceID, reason string, now int64) error {
	present, err := s.rotationTablesPresent(c)
	if err != nil || !present {
		return err
	}
	ops, err := c.Query("SELECT * FROM instance_rotation_ops WHERE issuer=? AND site_id=? AND device_id=? AND state='ISSUED'",
		s.Origin, s.SiteID, deviceID)
	if err != nil {
		return err
	}
	for _, op := range ops {
		if err := s.closeOp(c, op, reason, now); err != nil {
			return err
		}
	}
	return nil
}

// AuditRotationResolveRefused records a refusal after the key matched.
func (s *Store) AuditRotationResolveRefused(c *Conn, device *Row) error {
	return s.Audit(c, "rotation_resolve_refused", device.Str("id"), device.Any("user_id"))
}
