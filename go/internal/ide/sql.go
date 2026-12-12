package ide

import (
	"context"
	"database/sql"
	"errors"
	"strings"
)

// SQLRepository reads the existing instance schema. It creates no tables or
// columns and never reads gateway secret_enc, IDE passwords or key material.
type SQLRepository struct{ DB *sql.DB }

func (r SQLRepository) User(ctx context.Context, id int64) (User, error) {
	if r.DB == nil || id <= 0 {
		return User{}, ErrMissingUser
	}
	var u User
	var expiry sql.NullInt64
	var userSSH, planSSH bool
	var keyID string
	e := r.DB.QueryRowContext(ctx, `SELECT u.id,u.username,u.status,u.expires_at,COALESCE(u.ssh_access,0)!=0,COALESCE(p.ssh_access,0)!=0,COALESCE((SELECT k.key_id FROM gateway_keys k WHERE k.user_id=u.id AND k.key_id IS NOT NULL LIMIT 1),'') FROM users u LEFT JOIN plans p ON p.id=u.plan_id WHERE u.id=?`, id).Scan(&u.ID, &u.Username, &u.Status, &expiry, &userSSH, &planSSH, &keyID)
	if errors.Is(e, sql.ErrNoRows) {
		return User{}, ErrMissingUser
	}
	if e != nil {
		return User{}, e
	}
	u.ExpiresAt = expiry.Int64
	u.UserSSH = userSSH
	u.PlanSSH = planSSH
	u.GatewayKey = strings.TrimSpace(keyID) != ""
	return u, nil
}
func (r SQLRepository) IDE(ctx context.Context, id int64) (Access, error) {
	if r.DB == nil {
		return Access{}, ErrNotProvisioned
	}
	var a Access
	var temp int64
	e := r.DB.QueryRowContext(ctx, `SELECT port,temp FROM ide_access WHERE user_id=?`, id).Scan(&a.Port, &temp)
	if errors.Is(e, sql.ErrNoRows) {
		return Access{}, ErrNotProvisioned
	}
	if e != nil {
		return Access{}, e
	}
	a.Temporary = temp != 0
	return a, nil
}
