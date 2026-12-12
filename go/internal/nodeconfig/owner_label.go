package nodeconfig

// owner_label.go — the sharer's own name for a node (-15c, Kris: 「我的节点」
// cards get an inline rename). Centre-side only: the label is shown on the
// owner's cards and never sent to the node, the network list or buyers.
// One row per node; an empty label clears it. Every change is audited
// (auth_audit node.owner_label:<instance>).

import (
	"database/sql"
	"strings"
	"unicode"
)

// OwnerLabelSchema holds the owner labels.
const OwnerLabelSchema = `CREATE TABLE IF NOT EXISTS node_owner_labels(instance_id TEXT PRIMARY KEY,owner_id TEXT NOT NULL,label TEXT NOT NULL,updated INTEGER NOT NULL)`

// MaxOwnerLabelRunes bounds one label.
const MaxOwnerLabelRunes = 40

// ErrOwnerLabel is a label that is too long.
var ErrOwnerLabel = &Error{"label_too_long", "名称最多 40 个字。", "A name has at most 40 characters."}

// CleanOwnerLabel trims a label and drops control characters.
func CleanOwnerLabel(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)
	return strings.Join(strings.Fields(s), " ")
}

// SetOwnerLabel stores (or clears, label "") the owner's name for a node
// the owner is bound to (any license state).
func (s *Service) SetOwnerLabel(owner, instanceID, label string) error {
	if owner == "" || !instanceRe.MatchString(instanceID) {
		return ErrRemoveNotOwner
	}
	var bound string
	if err := s.DB.QueryRow(`SELECT owner_id FROM license_authority_bindings WHERE instance_id=?`, instanceID).Scan(&bound); err != nil || bound != owner {
		return ErrRemoveNotOwner
	}
	label = CleanOwnerLabel(label)
	if len([]rune(label)) > MaxOwnerLabelRunes {
		return ErrOwnerLabel
	}
	now := s.now()
	return s.tx(func(tx *sql.Tx) error {
		if label == "" {
			if _, err := tx.Exec(`DELETE FROM node_owner_labels WHERE instance_id=?`, instanceID); err != nil {
				return err
			}
		} else if _, err := tx.Exec(`INSERT INTO node_owner_labels(instance_id,owner_id,label,updated) VALUES(?,?,?,?)
ON CONFLICT(instance_id) DO UPDATE SET owner_id=excluded.owner_id,label=excluded.label,updated=excluded.updated`, instanceID, owner, label, now); err != nil {
			return err
		}
		action := "node.owner_label:" + instanceID
		if label == "" {
			action += ":cleared"
		}
		_, err := tx.Exec(`INSERT INTO auth_audit VALUES(?,?,?)`, owner, action, now)
		return err
	})
}

// OwnerLabels returns the owner's labels of the given nodes.
func (s *Service) OwnerLabels(owner string, ids []string) map[string]string {
	out := map[string]string{}
	if owner == "" || len(ids) == 0 {
		return out
	}
	want := map[string]bool{}
	for _, id := range ids {
		want[id] = true
	}
	rows, err := s.DB.Query(`SELECT instance_id,label FROM node_owner_labels WHERE owner_id=?`, owner)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var id, label string
		if rows.Scan(&id, &label) == nil && want[id] {
			out[id] = label
		}
	}
	return out
}

// RequestUpdateCheck is the owner's 「立即更新」 on a 我的节点 card: the
// same node_update_checks request the centre admin's 「立即检查更新」
// writes (sent with the next configuration to nodes with update_check).
// state is "requested", or "queued_unsupported" for an older node.
func (s *Service) RequestUpdateCheck(owner, instanceID string) (string, error) {
	if err := s.mustOwn(owner, instanceID); err != nil {
		return "", err
	}
	state := "requested"
	var caps string
	if s.DB.QueryRow(`SELECT caps FROM node_caps WHERE instance_id=?`, instanceID).Scan(&caps) != nil || !strings.Contains(","+caps+",", ","+CapUpdateCheck+",") {
		state = "queued_unsupported"
	}
	now := s.now()
	err := s.tx(func(tx *sql.Tx) error {
		if _, err := tx.Exec(`INSERT INTO node_update_checks(instance_id,requested_at,actor) VALUES(?,?,?)
ON CONFLICT(instance_id) DO UPDATE SET requested_at=excluded.requested_at,actor=excluded.actor`, instanceID, now, "owner:"+owner); err != nil {
			return err
		}
		_, err := tx.Exec(`INSERT INTO auth_audit VALUES(?,?,?)`, owner, "node.check_update:"+instanceID+":"+state, now)
		return err
	})
	return state, err
}
