package instanceweb

// ws_storage.go — storage quota per account per node.
//
//   - default: node-config PLATFORM_WS_QUOTA_GB (0 or unset = no quota);
//   - override per account (owner on the node admin page, or the centre
//     admin through the node-config channel): ws_quota_overrides;
//   - usage: every wsUsageEvery the root worker measures each account's
//     shared workspace (ws-usage); workspaces.json carries per seat
//     "storage":{"used","quota","trash","level"} (level ok|warn|over, warn
//     at 80 %) and the node "disk":{"total","free","nearly_full"};
//   - never deletes anything because of space: the level only drives the
//     Desktop/site warning and the owner/centre alerts.

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"os"
	"strconv"
	"strings"
	"sync"

	"openwises/platform/internal/wshygiene"
)

const wsUsageEvery = 600

// WSQuotaMax caps any quota value (1 PiB).
const WSQuotaMax = int64(1) << 50

type wsStorage struct {
	Used, Trash int64
}

type wsDiskState struct {
	Total, Free int64
	Full        bool
	Known       bool
}

var (
	wsUsageMu   sync.Mutex
	wsUsageLast = map[*App]int64{}
	wsUsage     = map[*App]map[string]wsStorage{} // buyer_ref -> usage
	wsDisk      = map[*App]wsDiskState{}
)

// wsQuotaDefault reads the node-config default in bytes (0 = none).
func wsQuotaDefault() int64 {
	v := strings.TrimSpace(os.Getenv("PLATFORM_WS_QUOTA_GB"))
	if v == "" {
		return 0
	}
	gb, err := strconv.ParseFloat(v, 64)
	if err != nil || gb <= 0 || math.IsNaN(gb) || gb*float64(1<<30) > float64(WSQuotaMax) {
		return 0
	}
	return int64(gb * float64(1<<30))
}

func wsQuotaTable(ctx context.Context, a *App) error {
	_, err := a.Store.DB.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS ws_quota_overrides(
		buyer_ref TEXT PRIMARY KEY, quota_bytes INTEGER NOT NULL, set_by TEXT NOT NULL, set_at INTEGER NOT NULL)`)
	return err
}

// ErrQuotaValue: a quota outside 0..WSQuotaMax or an unknown account.
var ErrQuotaValue = errors.New("workspace quota: bad value or account")

// SetWorkspaceQuota sets (bytes >= 0; 0 = no quota for this account) or
// clears (bytes < 0: back to the node default) one account's override. by
// is "owner:<admin user>" or "centre". Audited.
func (a *App) SetWorkspaceQuota(ctx context.Context, buyerRef string, bytes int64, by string) error {
	if !marketBuyerRe.MatchString(buyerRef) || bytes > WSQuotaMax || by == "" {
		return ErrQuotaValue
	}
	if err := wsQuotaTable(ctx, a); err != nil {
		return err
	}
	if row, err := a.Store.Row(ctx, "SELECT 1 FROM market_seats WHERE buyer_ref=? LIMIT 1", buyerRef); err != nil || row == nil {
		return ErrQuotaValue
	}
	var err error
	if bytes < 0 {
		_, err = a.Store.DB.ExecContext(ctx, "DELETE FROM ws_quota_overrides WHERE buyer_ref=?", buyerRef)
	} else {
		_, err = a.Store.DB.ExecContext(ctx, `INSERT INTO ws_quota_overrides(buyer_ref,quota_bytes,set_by,set_at) VALUES(?,?,?,?)
			ON CONFLICT(buyer_ref) DO UPDATE SET quota_bytes=excluded.quota_bytes, set_by=excluded.set_by, set_at=excluded.set_at`,
			buyerRef, bytes, by, a.nowUnix())
	}
	if err != nil {
		return err
	}
	_ = a.audit(ctx, nil, by, "workspace.quota_set", buyerRef[:11], "quota bytes "+strconv.FormatInt(bytes, 10))
	return nil
}

// workspaceQuota is the effective quota of an account (override, else the
// node default; 0 = none).
func (a *App) workspaceQuota(ctx context.Context, buyerRef string) int64 {
	if wsQuotaTable(ctx, a) == nil {
		if row, err := a.Store.Row(ctx, "SELECT quota_bytes FROM ws_quota_overrides WHERE buyer_ref=?", buyerRef); err == nil && row != nil {
			n, _ := toInt64(row["quota_bytes"])
			return n
		}
	}
	return wsQuotaDefault()
}

// workspaceStorage is the "storage" object of one seat (nil before the
// first measurement).
func (a *App) workspaceStorage(ctx context.Context, buyerRef string) map[string]any {
	wsUsageMu.Lock()
	u, ok := wsUsage[a][buyerRef]
	wsUsageMu.Unlock()
	if !ok {
		return nil
	}
	q := a.workspaceQuota(ctx, buyerRef)
	return map[string]any{"used": u.Used, "trash": u.Trash, "quota": q, "level": wshygiene.QuotaLevel(u.Used+u.Trash, q)}
}

// workspaceDisk is the node "disk" object (nil before the first measurement).
func (a *App) workspaceDisk() map[string]any {
	wsUsageMu.Lock()
	d := wsDisk[a]
	wsUsageMu.Unlock()
	if !d.Known {
		return nil
	}
	return map[string]any{"total": d.Total, "free": d.Free, "nearly_full": d.Full}
}

// WorkspaceDiskNearlyFull is for the node admin page banner.
func (a *App) WorkspaceDiskNearlyFull() bool {
	d := a.workspaceDisk()
	return d != nil && d["nearly_full"] == true
}

// wsUsageTargets: one active seat user per buyer account, with its ref.
func wsUsageTargets(ctx context.Context, c usrQ) ([]map[string]any, error) {
	return usrRows(ctx, c, `SELECT u.id AS id, u.username AS username, m.buyer_ref AS buyer_ref FROM users u JOIN market_seats m ON m.user_id=u.id
		WHERE u.id IN (SELECT MIN(u2.id) FROM users u2 JOIN market_seats m2 ON m2.user_id=u2.id WHERE u2.status='active' GROUP BY m2.buyer_ref)
		GROUP BY u.id ORDER BY u.id`)
}

type wsUsageReply struct {
	State string          `json:"state"`
	Used  int64           `json:"used"`
	Trash int64           `json:"trash_bytes"`
	Disk  *wshygiene.Disk `json:"disk"`
}

// workspaceUsagePass measures every account (every wsUsageEvery).
func (a *App) workspaceUsagePass(ctx context.Context, logf func(string)) {
	if _, ok := sharedWSWorkers.Load(a); !ok {
		return
	}
	now := a.nowUnix()
	wsUsageMu.Lock()
	if now-wsUsageLast[a] < wsUsageEvery {
		wsUsageMu.Unlock()
		return
	}
	wsUsageLast[a] = now
	wsUsageMu.Unlock()
	rows, err := wsUsageTargets(ctx, a.Store.DB)
	if err != nil {
		logf("workspace usage: " + err.Error())
		return
	}
	a.applyWorkspaceUsage(ctx, rows, logf)
}

func (a *App) applyWorkspaceUsage(ctx context.Context, rows []map[string]any, logf func(string)) {
	usage := map[string]wsStorage{}
	var disk *wshygiene.Disk
	for _, r := range rows {
		out, err := wsHygieneRun(a, ctx, "ws-usage", usrInt(r["id"]), pyStr(r["username"]), nil)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			continue
		}
		var rep wsUsageReply
		if json.Unmarshal(out, &rep) != nil || rep.State != "ok" {
			continue
		}
		usage[pyStr(r["buyer_ref"])] = wsStorage{Used: rep.Used, Trash: rep.Trash}
		if rep.Disk != nil {
			disk = rep.Disk
		}
	}
	wsUsageMu.Lock()
	wsUsage[a] = usage
	prev := wsDisk[a]
	if disk != nil {
		wsDisk[a] = wsDiskState{Total: disk.Total, Free: disk.Free, Full: disk.Full, Known: true}
	}
	cur := wsDisk[a]
	wsUsageMu.Unlock()
	if cur.Full && !prev.Full {
		logf("ALERT node disk nearly full: free " + strconv.FormatInt(cur.Free>>20, 10) + " MiB of " + strconv.FormatInt(cur.Total>>20, 10) + " MiB (nothing is deleted automatically)")
	}
	if !cur.Full && prev.Full {
		logf("node disk no longer nearly full")
	}
}
