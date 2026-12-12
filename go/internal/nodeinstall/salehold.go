package nodeinstall

// salehold.go — pilot nodes (Kris 2026-11-21): a node installed with an
// install code the Desktop app made in 测试模式 or for an account with the
// node_host override registers unlisted and on sale-hold: it is not in the
// public directory and its plans cannot go on sale until an administrator
// presses 「允许上架」 on the node's admin page (audited).

import (
	"database/sql"
	"errors"
	"strings"
)

// SaleHoldSchema is the additive DDL (applied by Initialize with Schema).
var SaleHoldSchema = []string{
	`CREATE TABLE IF NOT EXISTS node_install_pilot_codes(code_hash TEXT PRIMARY KEY,reason TEXT NOT NULL,created INTEGER NOT NULL)`,
	`CREATE TABLE IF NOT EXISTS node_sale_hold(instance_id TEXT PRIMARY KEY,reason TEXT NOT NULL,created INTEGER NOT NULL,
    released_at INTEGER NOT NULL DEFAULT 0,released_by TEXT NOT NULL DEFAULT '')`,
}

func init() { Schema = append(Schema, SaleHoldSchema...) }

// MarkPilotCode marks an issued install code as a pilot code (reason
// "test_mode" or "override").
func (s *Service) MarkPilotCode(code, reason string) error {
	if !codeRe.MatchString(code) {
		return ErrInvalidCode
	}
	_, err := s.DB.Exec(`INSERT INTO node_install_pilot_codes(code_hash,reason,created) VALUES(?,?,?) ON CONFLICT(code_hash) DO NOTHING`, hashCode(code), reason, s.Now())
	return err
}

// holdIfPilot puts instanceID on sale-hold when its code was a pilot code.
func (s *Service) holdIfPilot(codeHash, instanceID string, now int64) error {
	var reason string
	err := s.DB.QueryRow(`SELECT reason FROM node_install_pilot_codes WHERE code_hash=?`, codeHash).Scan(&reason)
	if errors.Is(err, sql.ErrNoRows) || err != nil && missingTableErr(err) {
		return nil
	}
	if err != nil {
		return err
	}
	_, err = s.DB.Exec(`INSERT INTO node_sale_hold(instance_id,reason,created) VALUES(?,?,?) ON CONFLICT(instance_id) DO UPDATE SET released_at=0,released_by='',reason=excluded.reason`, instanceID, reason, now)
	return err
}

func missingTableErr(err error) bool {
	m := strings.ToLower(err.Error())
	return strings.Contains(m, "no such table") || strings.Contains(m, "does not exist")
}

// SaleHeld reports whether instanceID is on sale-hold (q: *sql.DB, *sql.Tx).
func SaleHeld(q interface {
	QueryRow(string, ...any) *sql.Row
}, instanceID string) bool {
	var n int
	if err := q.QueryRow(`SELECT count(*) FROM node_sale_hold WHERE instance_id=? AND released_at=0`, instanceID).Scan(&n); err != nil {
		return false
	}
	return n > 0
}
