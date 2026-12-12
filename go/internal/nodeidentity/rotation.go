// rotation.go: #26 F1 private rotation-op schema (contract R1.5, R2.3).
//
// The two tables below are a PRIVATE engineering schema. They are only
// ever created by the explicit InitRotationSchema entry (operator /
// migration / synthetic test action). No production read, Authorize or
// Refresh path executes DDL: an opt-in rotation request on a database
// without this schema is refused statically by the caller (see
// RotationSchemaPresent) and never falls back to the legacy refresh.
package identity

import (
	"errors"
)

// RotationSchema is the private op/result schema (contract R1.5, as
// amended by R2.1 first_reserved_at and R2.3 close reasons). Plaintext
// tokens are never stored: digests only.
const RotationSchema = `
CREATE TABLE IF NOT EXISTS instance_rotation_ops (
 issuer TEXT NOT NULL, site_id TEXT NOT NULL, device_id TEXT NOT NULL,
 rotation_digest TEXT NOT NULL, old_refresh_digest TEXT NOT NULL,
 jkt TEXT NOT NULL, client_id TEXT NOT NULL, instance_id TEXT NOT NULL,
 owner_id TEXT NOT NULL, order_id TEXT NOT NULL, license_id TEXT NOT NULL,
 binding_revision INTEGER NOT NULL, issued_at INTEGER NOT NULL,
 first_reserved_at INTEGER NOT NULL,
 state TEXT NOT NULL CHECK (state IN ('ISSUED','CONFIRMED','CLOSED')),
 mint_count INTEGER NOT NULL CHECK (mint_count BETWEEN 1 AND 3),
 confirmed_generation INTEGER, closed_reason TEXT, updated_at INTEGER NOT NULL,
 PRIMARY KEY(issuer,site_id,device_id,rotation_digest),
 UNIQUE(issuer,site_id,device_id,old_refresh_digest)
);
CREATE TABLE IF NOT EXISTS instance_rotation_results (
 issuer TEXT NOT NULL, site_id TEXT NOT NULL, device_id TEXT NOT NULL,
 rotation_digest TEXT NOT NULL,
 generation INTEGER NOT NULL CHECK (generation BETWEEN 1 AND 3),
 access_digest TEXT NOT NULL UNIQUE, refresh_digest TEXT NOT NULL UNIQUE,
 reserved_at INTEGER NOT NULL, minted_at INTEGER NOT NULL,
 PRIMARY KEY(issuer,site_id,device_id,rotation_digest,generation),
 FOREIGN KEY(issuer,site_id,device_id,rotation_digest)
  REFERENCES instance_rotation_ops(issuer,site_id,device_id,rotation_digest) ON DELETE CASCADE
);
`

// rotationTables are the private tables RotationSchemaPresent requires.
var rotationTables = []string{"instance_rotation_ops", "instance_rotation_results"}

// InitRotationSchema is the ONLY entry that creates the private rotation
// schema. It is an explicit operator/migration/test action; it is not
// called by Initialize, by any service constructor, or by any request
// path. Only the instance profile has rotation ops.
func (s *Store) InitRotationSchema() error {
	if s.profile != InstanceProfile {
		return pairingError("invalid_request", 400)
	}
	return s.WithConn(func(c *Conn) error { return c.ExecuteScript(RotationSchema) })
}

// RotationSchemaPresent is a read-only check (no DDL, no write) that
// both private tables exist. It is false for any non-instance profile.
func (s *Store) RotationSchemaPresent() (bool, error) {
	if s.profile != InstanceProfile {
		return false, nil
	}
	present := false
	err := s.WithConn(func(c *Conn) error {
		rows, err := c.Query("SELECT name FROM sqlite_master WHERE type='table' AND name IN (?,?)",
			rotationTables[0], rotationTables[1])
		if err != nil {
			return err
		}
		present = len(rows) == len(rotationTables)
		return nil
	})
	return present, err
}

// Rotation-op values (contract R2.1, R3.1, R2.3; private engineering
// candidates, not production enablement).
const (
	RotationW              = int64(120) // reconcile window on t_res from op.issued_at
	RotationWPre           = int64(120) // pre-issue tolerance on t_res
	RotationQMax           = int64(120) // queue gate: stale iff t_w >= t_res+120
	RotationWc             = int64(300) // confirmation bound from op.issued_at
	RotationMaxGenerations = int64(3)   // M <= 3 minted generations per op
)

// RotationBinding is the authoritative binding view of a device's
// instance registration, resolved inside the writer transaction by the
// instance service (RotationAuthority).
type RotationBinding struct {
	InstanceID, OwnerID, OrderID, LicenseID string
	// Revision is the registration binding_revision.
	Revision int64
	// Current is true iff the current authoritative snapshot equals the
	// registration exactly (owner, order, license, instance, revision).
	Current bool
	// SameBinding is Current without the revision: the snapshot's owner,
	// order, license and instance still equal the registration.
	SameBinding bool
	// Active is true iff the snapshot is active at now (the legacy
	// refresh requirement); RenewUntil is the bounded device renewal.
	Active     bool
	RenewUntil int64
}

// RotationAuthorityFunc resolves the binding for a device at the writer
// clock. A nil binding means the device has no registration. Errors are
// hard (the transaction rolls back), as for the legacy snapshot check.
type RotationAuthorityFunc func(c *Conn, deviceID string, now int64) (*RotationBinding, error)

// RotationRequest is one opt-in refresh with a rotation_id. TRes is the
// proof-reservation time; TW is Store.Now() read after BEGIN IMMEDIATE
// and is the only writer clock.
type RotationRequest struct {
	RefreshToken, ClientID, RotationID string
	Proof                              *Proof
	TRes, TW                           int64
}

func (s *Store) rotationTablesPresent(c *Conn) (bool, error) {
	if s.profile != InstanceProfile {
		return false, nil
	}
	rows, err := c.Query("SELECT name FROM sqlite_master WHERE type='table' AND name IN (?,?)",
		rotationTables[0], rotationTables[1])
	if err != nil {
		return false, err
	}
	return len(rows) == len(rotationTables), nil
}

func (s *Store) rotationOp(c *Conn, deviceID, column, digest string) (*Row, error) {
	return c.QueryRow("SELECT * FROM instance_rotation_ops WHERE issuer=? AND site_id=? AND device_id=? AND "+column+"=?",
		s.Origin, s.SiteID, deviceID, digest)
}

// deleteGenerations DELETEs the access and refresh token rows of an op's
// generations (all of them, or all except keep when keep > 0).
func (s *Store) deleteGenerations(c *Conn, op *Row, keep int64) error {
	query := "SELECT access_digest, refresh_digest FROM instance_rotation_results WHERE issuer=? AND site_id=? AND device_id=? AND rotation_digest=? AND generation<>?"
	rows, err := c.Query(query, s.Origin, s.SiteID, op.Str("device_id"), op.Str("rotation_digest"), keep)
	if err != nil {
		return err
	}
	for _, r := range rows {
		if _, err := c.Exec(s.SQL("DELETE FROM desktop_tokens WHERE digest IN (?,?)"),
			r.Str("access_digest"), r.Str("refresh_digest")); err != nil {
			return err
		}
	}
	return nil
}

// closeOp is the class (a) whole-op close (R2.3 rule 4, R4.2 rule 3):
// DELETE every generation's rows, then mark the op CLOSED.
func (s *Store) closeOp(c *Conn, op *Row, reason string, now int64) error {
	if err := s.deleteGenerations(c, op, 0); err != nil {
		return err
	}
	if _, err := c.Exec("UPDATE instance_rotation_ops SET state='CLOSED', closed_reason=?, updated_at=? WHERE issuer=? AND site_id=? AND device_id=? AND rotation_digest=?",
		reason, now, s.Origin, s.SiteID, op.Str("device_id"), op.Str("rotation_digest")); err != nil {
		return err
	}
	return s.Audit(c, "rotation_closed", op.Str("device_id"), nil)
}

// closeDeviceOps closes every open op of a device that lost authority
// (revocation, identity change, replay revocation).
func (s *Store) closeDeviceOps(c *Conn, deviceID, reason string, now int64) error {
	present, err := s.rotationTablesPresent(c)
	if err != nil || !present {
		return err
	}
	ops, err := c.Query("SELECT * FROM instance_rotation_ops WHERE issuer=? AND site_id=? AND device_id=? AND state<>'CLOSED'",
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

// rotationRevoke is the 4ac C2 replay revocation, plus the op close.
func (s *Store) rotationRevoke(c *Conn, device *Row, now int64) (*TokenResult, *PairingError, error) {
	if _, err := c.Exec(s.SQL("UPDATE desktop_devices SET revoked_at=? WHERE id=?"), now, device.Str("id")); err != nil {
		return nil, nil, err
	}
	if err := s.Audit(c, "replay_revoked", device.Str("id"), device.Any("user_id")); err != nil {
		return nil, nil, err
	}
	if err := s.closeDeviceOps(c, device.Str("id"), "revoked", now); err != nil {
		return nil, nil, err
	}
	return nil, errInvalidGrant(), nil
}

// rotationSoft is a non-revoking, non-minting refusal with its audit.
func (s *Store) rotationSoft(c *Conn, device *Row, kind string) (*TokenResult, *PairingError, error) {
	if err := s.Audit(c, kind, device.Str("id"), device.Any("user_id")); err != nil {
		return nil, nil, err
	}
	return nil, errInvalidGrant(), nil
}

func opMatches(op, device *Row, in RotationRequest, b *RotationBinding) bool {
	return b.Current &&
		constTimeEqual(op.Str("jkt"), device.Str("jkt")) && constTimeEqual(op.Str("jkt"), in.Proof.Thumbprint) &&
		op.Str("client_id") == in.ClientID && op.Str("instance_id") == b.InstanceID &&
		op.Str("owner_id") == b.OwnerID && op.Str("order_id") == b.OrderID &&
		op.Str("license_id") == b.LicenseID && op.Int("binding_revision") == b.Revision
}

// RotateInTransaction is the #26 F1 center op machine for an opt-in
// refresh (contract R2.1 rows, in the R3.1 order, with R1.5 equality).
// The caller reserved the proof (TRes), opened BEGIN IMMEDIATE and read
// TW after the lock. Soft refusals are returned as the second value so
// the caller commits their side effects (revocation, op close, audit).
func (s *Store) RotateInTransaction(c *Conn, in RotationRequest) (*TokenResult, *PairingError, error) {
	if !c.InTransaction() {
		return nil, nil, errors.New("Rotation transaction required")
	}
	if s.profile != InstanceProfile || s.RotationAuthority == nil || in.Proof == nil {
		return nil, nil, errors.New("Instance rotation authority required")
	}
	if present, err := s.rotationTablesPresent(c); err != nil || !present {
		if err != nil {
			return nil, nil, err
		}
		return nil, errInvalidRequest(), nil
	}
	if renamedClient(s.profile, in.ClientID, "") {
		in.ClientID = s.profile.ClientID
	}
	if in.ClientID != s.profile.ClientID {
		return nil, errInvalidGrant(), nil
	}
	if err := s.RequireSiteAllowed(c); err != nil {
		return nil, nil, err
	}
	tokenDigest, err := s.Digest(in.RefreshToken)
	if err != nil {
		return nil, nil, err
	}
	rotDigest, err := s.Digest(in.RotationID)
	if err != nil {
		return nil, nil, err
	}
	row, err := c.QueryRow(s.SQL("SELECT * FROM desktop_tokens WHERE digest=? AND kind='refresh'"), tokenDigest)
	if err != nil {
		return nil, nil, err
	}
	var device *Row
	if row != nil {
		if device, err = s.device(c, row.Str("device_id")); err != nil {
			return nil, nil, err
		}
	}
	if row == nil || device == nil {
		return nil, errInvalidGrant(), nil
	}
	tW := in.TW
	// Order 1 (row 8): live() first.
	_, soft, hard := s.live(c, device, in.Proof, tW)
	if hard != nil {
		return nil, nil, hard
	}
	if soft != nil {
		if soft.Code == "device_revoked" {
			if err := s.closeDeviceOps(c, device.Str("id"), "revoked", tW); err != nil {
				return nil, nil, err
			}
		}
		return nil, soft, nil
	}
	b, err := s.RotationAuthority(c, device.Str("id"), tW)
	if err != nil {
		return nil, nil, err
	}
	if b == nil {
		return nil, errInvalidGrant(), nil
	}
	if !b.Active {
		return nil, nil, pairingError("license_inactive", 403)
	}
	opRot, err := s.rotationOp(c, device.Str("id"), "rotation_digest", rotDigest)
	if err != nil {
		return nil, nil, err
	}
	opOld, err := s.rotationOp(c, device.Str("id"), "old_refresh_digest", tokenDigest)
	if err != nil {
		return nil, nil, err
	}
	used := !row.Null("used_at")
	var op *Row
	// Order 2 (row 1): used refresh with no op, rotation_id mismatch, or
	// any R1.5 equality failure -> 4ac C2 replay revocation.
	switch {
	case opRot == nil && opOld == nil:
		if used || row.Int("expires_at") <= tW {
			return s.rotationRevoke(c, device, tW)
		}
		if !b.Current {
			return nil, nil, pairingError("binding_changed", 403)
		}
	case opRot == nil || opOld == nil || opRot.Str("old_refresh_digest") != tokenDigest:
		return s.rotationRevoke(c, device, tW)
	default:
		op = opRot
		if !opMatches(op, device, in, b) {
			return s.rotationRevoke(c, device, tW)
		}
		// Order 3 (row 2): true out-of-window replay.
		issued := op.Int("issued_at")
		if in.TRes < issued-RotationWPre || in.TRes >= issued+RotationW {
			return s.rotationRevoke(c, device, tW)
		}
	}
	// Order 4 (row 3): queue gate before ANY mint, op present or absent.
	if tW >= in.TRes+RotationQMax {
		return s.rotationSoft(c, device, "rotation_stale_queue")
	}
	if op == nil {
		// Order 5 (row 0): first ISSUE. The old refresh may itself be a
		// generation of an earlier op: its use confirms that op first.
		if refusal, err := s.rotationUse(c, "refresh", tokenDigest, device, tW); err != nil || refusal != nil {
			return nil, refusal, err
		}
		if !(b.RenewUntil > tW && b.RenewUntil <= tW+RefreshTTL) {
			return nil, nil, errors.New("Bounded instance-only renewal required")
		}
		if _, err := c.Exec(s.SQL("UPDATE desktop_devices SET expires_at=? WHERE id=?"), b.RenewUntil, device.Str("id")); err != nil {
			return nil, nil, err
		}
		device.vals["expires_at"] = b.RenewUntil
		if _, err := c.Exec(s.SQL("UPDATE desktop_tokens SET used_at=? WHERE digest=? AND used_at IS NULL"), tW, tokenDigest); err != nil {
			return nil, nil, err
		}
		if _, err := c.Exec(`INSERT INTO instance_rotation_ops(issuer,site_id,device_id,rotation_digest,old_refresh_digest,jkt,client_id,instance_id,owner_id,order_id,license_id,binding_revision,issued_at,first_reserved_at,state,mint_count,confirmed_generation,closed_reason,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,'ISSUED',1,NULL,NULL,?)`,
			s.Origin, s.SiteID, device.Str("id"), rotDigest, tokenDigest, device.Str("jkt"), in.ClientID,
			b.InstanceID, b.OwnerID, b.OrderID, b.LicenseID, b.Revision, tW, in.TRes, tW); err != nil {
			return nil, nil, err
		}
		result, err := s.mintGeneration(c, device, rotDigest, 1, in.TRes, tW)
		if err != nil {
			return nil, nil, err
		}
		if err := s.Audit(c, "rotated", device.Str("id"), device.Any("user_id")); err != nil {
			return nil, nil, err
		}
		return result, nil, nil
	}
	// Rows 4..7 (op present, full equality, inside [issued-W_pre, issued+W)).
	issued := op.Int("issued_at")
	if in.TRes < issued {
		return s.rotationSoft(c, device, "rotation_preissue_ignored")
	}
	mint := op.Int("mint_count")
	if op.Str("state") == "ISSUED" {
		if mint >= RotationMaxGenerations {
			return s.rotationSoft(c, device, "rotation_attempts_exhausted")
		}
		if tW < issued+RotationW {
			// Row 5: sibling g+1 alongside the existing generations.
			if _, err := c.Exec("UPDATE instance_rotation_ops SET mint_count=?, updated_at=? WHERE issuer=? AND site_id=? AND device_id=? AND rotation_digest=? AND state='ISSUED' AND mint_count=?",
				mint+1, tW, s.Origin, s.SiteID, device.Str("id"), rotDigest, mint); err != nil {
				return nil, nil, err
			}
			result, err := s.mintGeneration(c, device, rotDigest, mint+1, in.TRes, tW)
			if err != nil {
				return nil, nil, err
			}
			if err := s.Audit(c, "rotation_reconciled", device.Str("id"), device.Any("user_id")); err != nil {
				return nil, nil, err
			}
			return result, nil, nil
		}
	}
	return s.rotationSoft(c, device, "rotation_late_ignored")
}

func (s *Store) mintGeneration(c *Conn, device *Row, rotDigest string, generation, tRes, tW int64) (*TokenResult, error) {
	result, err := s.tokens(c, device, tW)
	if err != nil {
		return nil, err
	}
	accessDigest, err := s.Digest(result.AccessToken)
	if err != nil {
		return nil, err
	}
	refreshDigest, err := s.Digest(result.RefreshToken)
	if err != nil {
		return nil, err
	}
	if _, err := c.Exec("INSERT INTO instance_rotation_results VALUES(?,?,?,?,?,?,?,?,?)",
		s.Origin, s.SiteID, device.Str("id"), rotDigest, generation, accessDigest, refreshDigest, tRes, tW); err != nil {
		return nil, err
	}
	return result, nil
}

// rotationUse is the use-time gate (R2.3 rule 2/3, R3.2, R4.2). It runs
// only AFTER the presented token passed every request gate of the
// caller (row exists, kind, expiry, jkt, live, scope), at the writer
// clock now. A digest that is no op generation passes unchanged. The
// refusal (if any) is soft: the caller commits its side effects.
func (s *Store) rotationUse(c *Conn, kind, digest string, device *Row, now int64) (*PairingError, error) {
	present, err := s.rotationTablesPresent(c)
	if err != nil || !present {
		return nil, err
	}
	column, refusal := "access_digest", errInvalidToken()
	if kind == "refresh" {
		column, refusal = "refresh_digest", errInvalidGrant()
	}
	res, err := c.QueryRow("SELECT * FROM instance_rotation_results WHERE issuer=? AND site_id=? AND device_id=? AND "+column+"=?",
		s.Origin, s.SiteID, device.Str("id"), digest)
	if err != nil || res == nil {
		return nil, err
	}
	op, err := s.rotationOp(c, device.Str("id"), "rotation_digest", res.Str("rotation_digest"))
	if err != nil {
		return nil, err
	}
	if op == nil {
		return refusal, nil
	}
	generation := res.Int("generation")
	audit := func(kind string) error { return s.Audit(c, kind, device.Str("id"), device.Any("user_id")) }
	switch op.Str("state") {
	case "CONFIRMED":
		if !op.Null("confirmed_generation") && op.Int("confirmed_generation") == generation {
			// The winner is an ordinary pair; only a real binding loss closes it.
			b, err := s.rotationBinding(c, device, now)
			if err != nil {
				return nil, err
			}
			if b == nil || !b.SameBinding || op.Str("instance_id") != b.InstanceID || op.Str("owner_id") != b.OwnerID ||
				op.Str("order_id") != b.OrderID || op.Str("license_id") != b.LicenseID {
				if err := s.closeOp(c, op, "binding_changed", now); err != nil {
					return nil, err
				}
				return pairingError("binding_changed", 403), nil
			}
			return nil, nil
		}
		// R4.2 rule 2: retired sibling -> request-soft. Only this
		// sibling's own rows may go; the winner is never touched.
		if _, err := c.Exec(s.SQL("DELETE FROM desktop_tokens WHERE digest IN (?,?)"),
			res.Str("access_digest"), res.Str("refresh_digest")); err != nil {
			return nil, err
		}
		if err := audit("rotation_sibling_refused"); err != nil {
			return nil, err
		}
		return refusal, nil
	case "ISSUED":
	default: // CLOSED: make sure nothing of it is left usable.
		if err := s.deleteGenerations(c, op, 0); err != nil {
			return nil, err
		}
		if err := audit("rotation_closed_use"); err != nil {
			return nil, err
		}
		return refusal, nil
	}
	if now >= op.Int("issued_at")+RotationWc {
		if err := s.closeOp(c, op, "confirm_window_expired", now); err != nil {
			return nil, err
		}
		if err := audit("rotation_closed_use"); err != nil {
			return nil, err
		}
		return refusal, nil
	}
	if generation > op.Int("mint_count") {
		return refusal, nil
	}
	b, err := s.rotationBinding(c, device, now)
	if err != nil {
		return nil, err
	}
	if b == nil || !b.Current || !constTimeEqual(op.Str("jkt"), device.Str("jkt")) ||
		op.Str("instance_id") != b.InstanceID || op.Str("owner_id") != b.OwnerID ||
		op.Str("order_id") != b.OrderID || op.Str("license_id") != b.LicenseID ||
		op.Int("binding_revision") != b.Revision {
		if err := s.closeOp(c, op, "binding_changed", now); err != nil {
			return nil, err
		}
		return pairingError("binding_changed", 403), nil
	}
	if _, err := c.Exec("UPDATE instance_rotation_ops SET state='CONFIRMED', confirmed_generation=?, updated_at=? WHERE issuer=? AND site_id=? AND device_id=? AND rotation_digest=? AND state='ISSUED'",
		generation, now, s.Origin, s.SiteID, device.Str("id"), op.Str("rotation_digest")); err != nil {
		return nil, err
	}
	if err := s.deleteGenerations(c, op, generation); err != nil {
		return nil, err
	}
	return nil, audit("rotation_confirmed")
}

// rotationBinding resolves the authority, or nil when none is wired
// (then no generation can be confirmed: fail closed, nothing changed).
func (s *Store) rotationBinding(c *Conn, device *Row, now int64) (*RotationBinding, error) {
	if s.RotationAuthority == nil {
		return nil, errors.New("Instance rotation authority required")
	}
	return s.RotationAuthority(c, device.Str("id"), now)
}

// PruneRotation is the explicit rotation prune entry (R2.3 rule 5): at
// t_w >= issued_at+W_c every ISSUED op is CLOSED and its generation
// token rows DELETEd before any op/result row is removed; non-ISSUED
// op/result rows (digests only) are removed after RefreshTTL. It never
// creates the schema and is a no-op without it.
func (s *Store) PruneRotation() error {
	return s.WithConn(func(c *Conn) error {
		if err := c.BeginImmediate(); err != nil {
			return err
		}
		present, err := s.rotationTablesPresent(c)
		if err != nil || !present {
			return err
		}
		now := s.Now()
		ops, err := c.Query("SELECT * FROM instance_rotation_ops WHERE issuer=? AND site_id=? AND state='ISSUED' AND issued_at<=?",
			s.Origin, s.SiteID, now-RotationWc)
		if err != nil {
			return err
		}
		for _, op := range ops {
			if err := s.closeOp(c, op, "confirm_window_expired", now); err != nil {
				return err
			}
		}
		if _, err := c.Exec(`DELETE FROM instance_rotation_results WHERE EXISTS (SELECT 1 FROM instance_rotation_ops o
 WHERE o.issuer=instance_rotation_results.issuer AND o.site_id=instance_rotation_results.site_id
 AND o.device_id=instance_rotation_results.device_id AND o.rotation_digest=instance_rotation_results.rotation_digest
 AND o.issuer=? AND o.site_id=? AND o.state<>'ISSUED' AND o.updated_at<?)`, s.Origin, s.SiteID, now-RefreshTTL); err != nil {
			return err
		}
		_, err = c.Exec("DELETE FROM instance_rotation_ops WHERE issuer=? AND site_id=? AND state<>'ISSUED' AND updated_at<?",
			s.Origin, s.SiteID, now-RefreshTTL)
		return err
	})
}
