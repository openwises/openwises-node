package instanceweb

// ws_admin.go — the node owner's view of one account's cloud storage on the
// user page: usage, the effective quota and an override
// (blank = the node default). Nothing is ever deleted because of space.

import (
	"context"
	"errors"
	"math"
	"net/http"
	"strconv"
	"strings"
)

// adminWorkspaceInfo is the "ws" object of the user page (nil when the user
// is not a main-site seat).
func (a *App) adminWorkspaceInfo(ctx context.Context, uid int64, r *http.Request) map[string]any {
	row, err := a.Store.Row(ctx, "SELECT buyer_ref FROM market_seats WHERE user_id=? ORDER BY created_at DESC LIMIT 1", uid)
	if err != nil || row == nil || !marketBuyerRe.MatchString(pyStr(row["buyer_ref"])) {
		return nil
	}
	ref := pyStr(row["buyer_ref"])
	out := map[string]any{"quota": humanBytes(a.workspaceQuota(ctx, ref)), "default": humanBytes(wsQuotaDefault()), "override": ""}
	if wsQuotaTable(ctx, a) == nil {
		if o, err := a.Store.Row(ctx, "SELECT quota_bytes FROM ws_quota_overrides WHERE buyer_ref=?", ref); err == nil && o != nil {
			n, _ := toInt64(o["quota_bytes"])
			out["override"] = strconv.FormatFloat(float64(n)/float64(1<<30), 'f', -1, 64)
		}
	}
	if st := a.workspaceStorage(ctx, ref); st != nil {
		out["used"] = humanBytes(st["used"].(int64) + st["trash"].(int64))
		out["level"] = st["level"]
	}
	// plain text: the template renders it with helptip (render.go)
	out["tip"] = a.nodeText(r, "每个买家账号在本节点有一个存储空间，由它的所有席位和智能体共用。30 天回收站里的文件也计入。超出配额不会删除任何文件，只会提醒买家清理。", "One storage space per buyer account on this node, shared by all its seats and agents. Files in the 30-day trash count too. Over the quota nothing is deleted; the buyer is asked to clean up.")
	return out
}

func humanBytes(n int64) string {
	if n <= 0 {
		return ""
	}
	units := []string{"B", "KB", "MB", "GB", "TB", "PB"}
	f, i := float64(n), 0
	for f >= 1024 && i < len(units)-1 {
		f /= 1024
		i++
	}
	if i == 0 {
		return strconv.FormatInt(n, 10) + " B"
	}
	return strconv.FormatFloat(math.Round(f*10)/10, 'f', -1, 64) + " " + units[i]
}

// errQuotaForm: the GB field is not blank or a number 0..WSQuotaMax.
var errQuotaForm = errors.New("quota: enter a number of GB, or leave it blank for the node default")

// adminSetWorkspaceQuota handles the user-page form: blank = node default.
func (a *App) adminSetWorkspaceQuota(ctx context.Context, uid int64, gb, actor string) error {
	row, err := a.Store.Row(ctx, "SELECT buyer_ref FROM market_seats WHERE user_id=? ORDER BY created_at DESC LIMIT 1", uid)
	if err != nil {
		return err
	}
	if row == nil {
		return ErrQuotaValue
	}
	gb = strings.TrimSpace(gb)
	bytes := int64(-1)
	if gb != "" {
		f, err := strconv.ParseFloat(gb, 64)
		if err != nil || f < 0 || math.IsNaN(f) || math.IsInf(f, 0) || f*float64(1<<30) > float64(WSQuotaMax) {
			return errQuotaForm
		}
		bytes = int64(f * float64(1<<30))
	}
	return a.SetWorkspaceQuota(ctx, pyStr(row["buyer_ref"]), bytes, "owner:"+actor)
}
