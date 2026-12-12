package nodeconfig

// sale_pause.go — the sharer's 「暂停销售」 for one node (Kris 2026-11-21,
// 我的节点): every plan on sale goes off sale in one step and the same
// plans come back with 「恢复销售」. Seats already sold keep running; hand
// assigned seats can still be given on off-sale plans.

import (
	"database/sql"
	"encoding/json"
	"errors"
)

// SalePauseSchema remembers which plans a pause took off sale.
const SalePauseSchema = `CREATE TABLE IF NOT EXISTS node_sale_pause(instance_id TEXT PRIMARY KEY,refs TEXT NOT NULL,created INTEGER NOT NULL)`

// ErrNothingOnSale is a pause of a node with no plan on sale.
var ErrNothingOnSale = &Error{"nothing_on_sale", "这个节点没有在售的套餐。", "This node has no plan on sale."}

// SalesPaused reports whether instanceID's sales are paused (and since when).
func (s *Service) SalesPaused(instanceID string) (bool, int64) {
	var at int64
	if err := s.DB.QueryRow(`SELECT created FROM node_sale_pause WHERE instance_id=?`, instanceID).Scan(&at); err != nil {
		return false, 0
	}
	return true, at
}

// PauseSales takes every plan of the owner's node off sale.
func (s *Service) PauseSales(owner, instanceID string) error {
	if err := s.mustOwn(owner, instanceID); err != nil {
		return err
	}
	now := s.now()
	return s.tx(func(tx *sql.Tx) error {
		var x int
		if err := tx.QueryRow(`SELECT count(*) FROM node_sale_pause WHERE instance_id=?`, instanceID).Scan(&x); err != nil {
			return err
		}
		if x > 0 {
			return nil
		}
		plans, err := loadPlans(tx, instanceID)
		if err != nil {
			return err
		}
		refs := []string{}
		for _, p := range plans {
			if p.Enabled {
				refs = append(refs, p.Ref)
			}
		}
		if len(refs) == 0 {
			return ErrNothingOnSale
		}
		for _, ref := range refs {
			if _, err := tx.Exec(`UPDATE node_plans SET enabled=0,updated=? WHERE ref=? AND instance_id=?`, now, ref, instanceID); err != nil {
				return err
			}
		}
		raw, _ := json.Marshal(refs)
		if _, err := tx.Exec(`INSERT INTO node_sale_pause(instance_id,refs,created) VALUES(?,?,?)`, instanceID, string(raw), now); err != nil {
			return err
		}
		return bump(tx, instanceID, now)
	})
}

// ResumeSales puts the plans a pause took off sale back on sale (plans
// deleted meanwhile are skipped).
func (s *Service) ResumeSales(owner, instanceID string) error {
	if err := s.mustOwn(owner, instanceID); err != nil {
		return err
	}
	if err := s.restricted(owner); err != nil {
		return err
	}
	if paused, _ := s.SalesPaused(instanceID); paused && s.locationMissing(instanceID) {
		return ErrLocationRequired
	}
	now := s.now()
	return s.tx(func(tx *sql.Tx) error {
		var raw string
		err := tx.QueryRow(`SELECT refs FROM node_sale_pause WHERE instance_id=?`, instanceID).Scan(&raw)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		var refs []string
		_ = json.Unmarshal([]byte(raw), &refs)
		for _, ref := range refs {
			if !ValidPlanRef(ref) {
				continue
			}
			if _, err := tx.Exec(`UPDATE node_plans SET enabled=1,updated=? WHERE ref=? AND instance_id=?`, now, ref, instanceID); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(`DELETE FROM node_sale_pause WHERE instance_id=?`, instanceID); err != nil {
			return err
		}
		return bump(tx, instanceID, now)
	})
}
