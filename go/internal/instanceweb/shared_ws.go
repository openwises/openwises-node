package instanceweb

// shared_ws.go — one workspace per buyer account per node.
// The root ops worker does the work (ws-attach: account group, merge of the
// old per-seat workspace, bind mount on ~/workspace, group-rw repair); it
// reads the buyer itself from market_seats. The web only says when:
//   - right after a main-site seat user is provisioned or relinked;
//   - every sharedWSEvery for each active seat user: re-mounts after a node
//     reboot or self-update and repairs modes agents changed (chmod 600,
//     files moved in from /tmp).

import (
	"context"
	"sync"
	"time"
)

const sharedWSEvery = 120

var (
	sharedWSWorkers sync.Map // *App -> *OpsWorker
	sharedWSLast    sync.Map // *App -> int64
)

func (a *App) sharedWorkspaceAttach(ctx context.Context, id int64, username string) error {
	v, ok := sharedWSWorkers.Load(a)
	if !ok {
		return nil // no root worker on this install: private workspaces
	}
	_, err := v.(*OpsWorker).Run(ctx, "ws-attach", id, username, "")
	return err
}

// sharedWorkspacePass attaches every active main-site seat user.
func (a *App) sharedWorkspacePass(ctx context.Context, logf func(string)) {
	if _, ok := sharedWSWorkers.Load(a); !ok {
		return
	}
	now := a.nowUnix()
	if v, ok := sharedWSLast.Load(a); ok && now-v.(int64) < sharedWSEvery {
		return
	}
	sharedWSLast.Store(a, now)
	rows, err := usrRows(ctx, a.Store.DB, "SELECT DISTINCT u.id, u.username FROM users u JOIN market_seats m ON m.user_id=u.id WHERE u.status='active'")
	if err != nil {
		logf("shared workspace pass: " + err.Error())
		return
	}
	for _, r := range rows {
		if err := a.sharedWorkspaceAttach(ctx, usrInt(r["id"]), pyStr(r["username"])); err != nil {
			if ctx.Err() != nil {
				return
			}
			logf("shared workspace " + pyStr(r["username"]) + ": " + err.Error())
		}
	}
}

// sharedWSHealEvery is the quick heal pass (coordinator 2026-12-06): one seat
// of an account may chmod 600 a file the other seat needs. Only accounts with
// two or more active seats, and only entries changed lately (ws-heal ->
// sharedws.HealChanged); the 120 s attach pass stays the full fallback.
const sharedWSHealEvery = 30 * time.Second

// sharedWSHealTargets returns one active seat user per account that has two
// or more active seat users on this node.
func sharedWSHealTargets(ctx context.Context, c usrQ) ([]map[string]any, error) {
	return usrRows(ctx, c, `SELECT MIN(u.id) AS id, u.username AS username FROM users u JOIN market_seats m ON m.user_id=u.id
		WHERE u.status='active' GROUP BY m.buyer_ref HAVING COUNT(DISTINCT u.id) >= 2 ORDER BY id`)
}

// sharedWorkspaceHealPass runs ws-heal once for each such account.
func (a *App) sharedWorkspaceHealPass(ctx context.Context, logf func(string)) {
	v, ok := sharedWSWorkers.Load(a)
	if !ok {
		return
	}
	rows, err := sharedWSHealTargets(ctx, a.Store.DB)
	if err != nil {
		logf("shared workspace heal: " + err.Error())
		return
	}
	for _, r := range rows {
		if _, err := v.(*OpsWorker).Run(ctx, "ws-heal", usrInt(r["id"]), pyStr(r["username"]), ""); err != nil {
			if ctx.Err() != nil {
				return
			}
			logf("shared workspace heal " + pyStr(r["username"]) + ": " + err.Error())
		}
	}
}

// RunSharedWorkspaceHeal runs the quick heal pass every sharedWSHealEvery.
func RunSharedWorkspaceHeal(ctx context.Context, a *App) {
	logf := func(m string) { a.logf("instance: %s", m) }
	t := time.NewTicker(sharedWSHealEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			a.sharedWorkspaceHealPass(ctx, logf)
		}
	}
}
