package nodeinstall

// autonetwork.go — automatic networking, on by default with a per-node
// opt-out (-16). A newly bound node gets its network job (public tunnel
// and listing, hub instance_network_policy) without a step of its own:
// the bind records the consent (instance_network_consent_pending; hub
// tunnels.go turns it into the policy when the node asks for its
// tunnel). The owner can switch it off per node on the node card
// (SetAutoNetwork); an explicit 「不公开」 in the deploy step is the same
// switch, off. An administrator's suspension (node_suspensions, which
// bans also write) stays authoritative: no automatic or owner switch-on
// touches a suspended node.

import (
	"database/sql"
	"errors"
)

// AutoNetworkSchema is the additive DDL (applied by Initialize with Schema).
var AutoNetworkSchema = []string{
	`CREATE TABLE IF NOT EXISTS node_auto_network(instance_id TEXT PRIMARY KEY,owner_id TEXT NOT NULL,enabled INTEGER NOT NULL,
    updated INTEGER NOT NULL,actor TEXT NOT NULL)`,
}

func init() { Schema = append(Schema, AutoNetworkSchema...) }

var (
	// ErrNodeSuspended: the platform suspended the node; only an
	// administrator can bring its networking back.
	ErrNodeSuspended = &Error{"node_suspended"}
	// ErrNotOwner: the account holds no live node with this id.
	ErrNotOwner = &Error{"not_found"}
)

// Suspended reports whether instanceID has an administrator's suspension
// (a missing table is no).
func (s *Service) Suspended(instanceID string) bool {
	var n int
	if err := s.DB.QueryRow(`SELECT count(*) FROM node_suspensions WHERE instance_id=?`, instanceID).Scan(&n); err != nil {
		return false
	}
	return n > 0
}

// AutoNetworkOn is the one reading of a node's networking state, shown
// by the card switch and by the 「公开」 consent page alike: the hub
// policy when there is one (on only while it is allowed and bound to the
// node's current device), else the owner's switch, else a recorded
// consent that waits for the node.
func (s *Service) AutoNetworkOn(instanceID string) bool {
	var allowed int64
	var device string
	if err := s.DB.QueryRow(`SELECT allowed,device_id FROM instance_network_policy WHERE instance_id=?`, instanceID).Scan(&allowed, &device); err == nil {
		if allowed != 1 {
			return false
		}
		var current string
		if s.DB.QueryRow(`SELECT device_id FROM instance_registrations WHERE instance_id=?`, instanceID).Scan(&current) == nil && current != device {
			return false
		}
		return true
	}
	if s.switchedOff(instanceID) {
		return false
	}
	var n int
	if err := s.DB.QueryRow(`SELECT count(*) FROM instance_network_consent_pending WHERE instance_id=?`, instanceID).Scan(&n); err != nil {
		return false
	}
	return n > 0
}

// AutoNetworkOff is !AutoNetworkOn (the card shows 关).
func (s *Service) AutoNetworkOff(instanceID string) bool { return !s.AutoNetworkOn(instanceID) }

// switchedOff: the owner's switch, or a withdrawn hub policy, says off.
func (s *Service) switchedOff(instanceID string) bool {
	var on int64 = 1
	if err := s.DB.QueryRow(`SELECT enabled FROM node_auto_network WHERE instance_id=?`, instanceID).Scan(&on); err == nil && on == 0 {
		return true
	}
	var allowed int64 = 1
	if err := s.DB.QueryRow(`SELECT allowed FROM instance_network_policy WHERE instance_id=?`, instanceID).Scan(&allowed); err == nil && allowed == 0 {
		return true
	}
	return false
}

// AutoNetworkAllowed is whether a bind may record instanceID's network
// consent by itself: not switched off and not suspended.
func (s *Service) AutoNetworkAllowed(instanceID string) bool {
	return s != nil && !s.switchedOff(instanceID) && !s.Suspended(instanceID)
}

// bumpQueue makes the node's next network report republish (as hub
// NetworkReports.Consent does).
func bumpQueue(tx *sql.Tx, instanceID string) error {
	_, err := tx.Exec(`UPDATE instance_network_queue SET published_sequence=0,published_digest='',
            next_at=CASE WHEN queue_state='ready' THEN 0 ELSE next_at END,
            queue_revision=queue_revision+1 WHERE instance_id=?`, instanceID)
	if err != nil && missingTableErr(err) {
		return nil
	}
	return err
}

// SetAutoNetwork switches instanceID's automatic networking for owner.
// Off withdraws a pending or given consent at once; on records the
// consent again (applied when the node next asks for its tunnel) unless
// the node is suspended.
func (s *Service) SetAutoNetwork(owner, instanceID string, on bool) error {
	if _, ok := s.liveBinding(owner, instanceID); !ok {
		return ErrNotOwner
	}
	if on && s.Suspended(instanceID) {
		return ErrNodeSuspended
	}
	now := s.Now()
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	enabled, action := 0, "node.auto_network_off:"
	if on {
		enabled, action = 1, "node.auto_network_on:"
	}
	if _, err := tx.Exec(`INSERT INTO node_auto_network(instance_id,owner_id,enabled,updated,actor) VALUES(?,?,?,?,?)
 ON CONFLICT(instance_id) DO UPDATE SET owner_id=excluded.owner_id,enabled=excluded.enabled,updated=excluded.updated,actor=excluded.actor`,
		instanceID, owner, enabled, now, owner); err != nil {
		return err
	}
	ignoreMissing := func(err error) error {
		if err != nil && missingTableErr(err) {
			return nil
		}
		return err
	}
	if on {
		var allowed int64 = -1
		if err := tx.QueryRow(`SELECT allowed FROM instance_network_policy WHERE instance_id=? AND owner_id=?`, instanceID, owner).Scan(&allowed); err != nil &&
			!errors.Is(err, sql.ErrNoRows) && !missingTableErr(err) {
			return err
		}
		if allowed != -1 {
			var current string
			if err := tx.QueryRow(`SELECT device_id FROM instance_registrations WHERE instance_id=? AND owner_id=?`, instanceID, owner).Scan(&current); err != nil {
				current = ""
			}
			if _, err := tx.Exec(`UPDATE instance_network_policy SET allowed=1,device_id=CASE WHEN ?<>'' THEN ? ELSE device_id END,updated_at=?
 WHERE instance_id=? AND owner_id=? AND updated_at<=?`, current, current, now, instanceID, owner, now); err != nil {
				return err
			}
			if err := bumpQueue(tx, instanceID); err != nil {
				return err
			}
		} else if allowed == -1 {
			if _, err := tx.Exec(`INSERT INTO instance_network_consent_pending(instance_id,owner_id,created) VALUES(?,?,?)
 ON CONFLICT(instance_id) DO UPDATE SET owner_id=excluded.owner_id,created=excluded.created`, instanceID, owner, now); ignoreMissing(err) != nil {
				return err
			}
		}
	} else {
		if _, err := tx.Exec(`DELETE FROM instance_network_consent_pending WHERE instance_id=?`, instanceID); ignoreMissing(err) != nil {
			return err
		}
		res, err := tx.Exec(`UPDATE instance_network_policy SET allowed=0,updated_at=? WHERE instance_id=? AND owner_id=? AND allowed=1`, now, instanceID, owner)
		if ignoreMissing(err) != nil {
			return err
		}
		if err == nil {
			if n, _ := res.RowsAffected(); n > 0 {
				if err := bumpQueue(tx, instanceID); err != nil {
					return err
				}
			}
		}
	}
	if _, err := tx.Exec(`INSERT INTO auth_audit(actor,action,at) VALUES(?,?,?)`, owner, action+instanceID, now); ignoreMissing(err) != nil {
		return err
	}
	return tx.Commit()
}

// optOutFromHint records a deploy step's explicit 「不公开」 as the
// switch, off (owner's own choice; a later switch-on is the owner's).
func (s *Service) optOutFromHint(owner, instanceID string, now int64) error {
	_, err := s.DB.Exec(`INSERT INTO node_auto_network(instance_id,owner_id,enabled,updated,actor) VALUES(?,?,0,?,?)
 ON CONFLICT(instance_id) DO UPDATE SET enabled=0,updated=excluded.updated,actor=excluded.actor`, instanceID, owner, now, owner)
	return err
}
