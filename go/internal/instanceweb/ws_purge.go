package instanceweb

// ws_purge.go — the 30-day trash of 「清理重复文件」:
// once a day the web asks the root worker to purge expired entries for one
// seat user of each account. Only expired trash entries are removed; nothing
// is ever deleted because of space.

import (
	"context"
	"sync"
)

const wsPurgeEvery = 24 * 60 * 60

var wsPurgeLast sync.Map // *App -> int64

// wsPurgeTargets returns one active seat user per buyer account.
func wsPurgeTargets(ctx context.Context, c usrQ) ([]map[string]any, error) {
	return usrRows(ctx, c, `SELECT id, username FROM users WHERE id IN (SELECT MIN(u.id) FROM users u JOIN market_seats m ON m.user_id=u.id
		WHERE u.status='active' GROUP BY m.buyer_ref) ORDER BY id`)
}

func (a *App) workspaceTrashPurgePass(ctx context.Context, logf func(string)) {
	v, ok := sharedWSWorkers.Load(a)
	if !ok {
		return
	}
	now := a.nowUnix()
	if last, ok := wsPurgeLast.Load(a); ok && now-last.(int64) < wsPurgeEvery {
		return
	}
	wsPurgeLast.Store(a, now)
	rows, err := wsPurgeTargets(ctx, a.Store.DB)
	if err != nil {
		logf("workspace trash purge: " + err.Error())
		return
	}
	for _, r := range rows {
		if _, err := v.(*OpsWorker).RunHygiene(ctx, "ws-purge", usrInt(r["id"]), pyStr(r["username"]), nil); err != nil {
			if ctx.Err() != nil {
				return
			}
			logf("workspace trash purge " + pyStr(r["username"]) + ": " + err.Error())
		}
	}
}
