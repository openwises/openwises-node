package nodeconfig

// removal.go — the owner's 「删除节点」 (owner 2026-11-14): a node the
// owner holds is retired in one transaction (device and license binding
// revoked, registration and pending confirmations removed, an audit row
// kept) and queued in node_removals; the worker plane then deletes its
// Cloudflare tunnel, CNAME and IDE hostnames (cfprovider.Purge, the same
// step as the --purge-node-cloudflare one-shot) and marks the row purged.
// 我的节点 no longer lists a removed node.

import (
	"database/sql"
	"errors"
)

// NodeRemovalSchema queues removed nodes for the Cloudflare clean-up.
const NodeRemovalSchema = `CREATE TABLE IF NOT EXISTS node_removals(instance_id TEXT PRIMARY KEY,owner_id TEXT NOT NULL,
    requested INTEGER NOT NULL,purged INTEGER NOT NULL DEFAULT 0,attempts INTEGER NOT NULL DEFAULT 0)`

// ErrRemoveNotOwner: not the node's bound owner.
var ErrRemoveNotOwner = errors.New("not_owner")

// RemoveNode retires instanceID for owner (idempotent for a node already
// removed by the same owner).
func (s *Service) RemoveNode(owner, instanceID string) error {
	return s.removeNode(owner, instanceID, false)
}

func (s *Service) removeNode(owner, instanceID string, requireUnused bool) error {
	if owner == "" || !instanceRe.MatchString(instanceID) {
		return ErrRemoveNotOwner
	}
	var bound string
	if err := s.DB.QueryRow(`SELECT owner_id FROM license_authority_bindings WHERE instance_id=?`, instanceID).Scan(&bound); err != nil || bound != owner {
		return ErrRemoveNotOwner
	}
	now := s.now()
	return s.tx(func(tx *sql.Tx) error {
		if requireUnused {
			if n, err := activeSeats(tx, instanceID, now); err != nil {
				return err
			} else if n > 0 {
				return ErrRemoveHasSeats
			}
		}
		steps := []struct {
			q        string
			args     []any
			optional bool
		}{
			{`UPDATE instance_identity_devices SET revoked_at=? WHERE revoked_at IS NULL AND id IN (SELECT device_id FROM instance_registrations WHERE instance_id=?)`, []any{now, instanceID}, true},
			{`UPDATE license_authority_bindings SET status='revoked',revision=revision+1 WHERE instance_id=? AND status<>'revoked'`, []any{instanceID}, false},
			{`DELETE FROM instance_registrations WHERE instance_id=?`, []any{instanceID}, false},
			{`DELETE FROM instance_enrollments WHERE instance_id=? AND used_at IS NULL`, []any{instanceID}, true},
			{`INSERT INTO node_removals(instance_id,owner_id,requested,purged,attempts) VALUES(?,?,?,0,0) ON CONFLICT(instance_id) DO NOTHING`, []any{instanceID, owner, now}, false},
			{`INSERT INTO auth_audit VALUES(?,?,?)`, []any{owner, "node.owner_removed:" + instanceID, now}, false},
		}
		for _, st := range steps {
			if _, err := tx.Exec(st.q, st.args...); err != nil {
				if st.optional && missingTable(err) {
					continue
				}
				return err
			}
		}
		return nil
	})
}

// Removed reports whether the owner removed instanceID.
func (s *Service) Removed(instanceID string) bool {
	var n int
	if err := s.DB.QueryRow(`SELECT count(*) FROM node_removals WHERE instance_id=?`, instanceID).Scan(&n); err != nil {
		return false
	}
	return n > 0
}

// PendingRemovals lists removed nodes whose Cloudflare clean-up is not
// done yet (at most limit, fewest attempts first).
func (s *Service) PendingRemovals(limit int) ([]string, error) {
	rows, err := s.DB.Query(`SELECT instance_id FROM node_removals WHERE purged=0 AND attempts<50 ORDER BY attempts,requested LIMIT ?`, limit)
	if err != nil {
		if missingTable(err) {
			return nil, nil
		}
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// RemovalPurged records one clean-up attempt (ok = done).
func (s *Service) RemovalPurged(instanceID string, ok bool) error {
	if ok {
		_, err := s.DB.Exec(`UPDATE node_removals SET purged=?,attempts=attempts+1 WHERE instance_id=?`, s.now(), instanceID)
		return err
	}
	_, err := s.DB.Exec(`UPDATE node_removals SET attempts=attempts+1 WHERE instance_id=?`, instanceID)
	return err
}
