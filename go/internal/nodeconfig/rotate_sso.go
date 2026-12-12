package nodeconfig

import (
	"database/sql"
	"errors"
)

// ErrNoNodeConfig: the node has no config row yet (never exchanged).
var ErrNoNodeConfig = errors.New("nodeconfig: no config for this node")

// RotateSSO replaces the node's admin sign-in key (node_config.sso_secret)
// with a fresh random one and bumps rev in one transaction, so the node
// receives the new key at its next exchange. It returns the new rev; the
// secret itself is never returned or logged.
func (s *Service) RotateSSO(instanceID string) (int64, error) {
	if !instanceRe.MatchString(instanceID) {
		return 0, ErrState
	}
	tx, err := s.DB.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	res, err := tx.Exec(`UPDATE node_config SET sso_secret=?,rev=rev+1,updated=? WHERE instance_id=?`, randHex(32), s.Now(), instanceID)
	if err != nil {
		return 0, err
	}
	if n, err := res.RowsAffected(); err != nil {
		return 0, err
	} else if n != 1 {
		return 0, ErrNoNodeConfig
	}
	var rev int64
	if err := tx.QueryRow(`SELECT rev FROM node_config WHERE instance_id=?`, instanceID).Scan(&rev); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return 0, ErrNoNodeConfig
		}
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return rev, nil
}
