//go:build linux

package instanceweb

import (
	"context"

	"openwises/platform/internal/gateway"
	"openwises/platform/internal/ops"
)

// Account cutoff wiring: Root's ops.AccountLocker (pkill -KILL -u, usermod
// --expiredate 1, anchored unlink of ~/.ssh/authorized_keys) is the
// Enforcer.Accounts implementation. It adds no sudo rule: when the process
// is not running as root it refuses with ops.ErrAccountLockPermission
// ("existing root execution permission required"), logged per user by the
// cutoff pass. It only locks accounts already marked expired/suspended, so
// it is not used for the admin suspend path, which (like Python's
// enforce.disconnect) locks before marking; that path keeps the usr host
// seam.

// wireOpsGateway is ops.Gateway: remove exactly this key id, idempotently.
type wireOpsGateway struct{ c *gateway.Client }

func (g wireOpsGateway) RemoveKey(_ context.Context, _ int64, keyID string) error {
	return g.c.RemoveKey(keyID)
}

// EnforceWiring is the account-cutoff wiring for cmd/instance.
type EnforceWiring struct {
	Gateway *gateway.Client // nil: users with a key cannot be cut off (ErrUnavailable)
}

// WireEnforcer returns the ops.Enforcer for the periodic cutoff pass, with
// ops.AccountLocker as Enforcer.Accounts.
func WireEnforcer(a *App, w EnforceWiring) *ops.Enforcer {
	e := &ops.Enforcer{DB: a.Store.DB, Accounts: ops.NewAccountLocker(a.Store.DB, nil), Now: a.Now}
	if w.Gateway != nil {
		e.Gateway = wireOpsGateway{w.Gateway}
	}
	return e
}

// The periodic pass is RunCheckAll (wire_checkall.go), the full port of
// enforce.check_all.
