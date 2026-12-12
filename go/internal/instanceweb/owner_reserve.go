package instanceweb

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"openwises/platform/internal/modproxy"
	"strconv"
	"strings"
	"sync"
	"time"

	"openwises/platform/internal/gateway"
)

// Owner reserve: the node owner's own gateway keys stop at a set share
// (default 80%) of the shared Claude subscription's 5-hour and weekly
// windows, so paid seats keep the rest. Buyers are users who bought a seat
// (market_seats), paid an order (payment_orders 'applied') or were given
// access through the share link / QR code (invites kind 'invite'); every
// other user's key counts as the owner's own use. A password-reset link
// (kind 'reset') does not make a user a buyer. The gateway enforces the line;
// this file sets it, marks the keys and shows the split.

// reserveWarnPercent is when the 状态 page warns the owner.
const reserveWarnPercent = 90.0

var reserveRunners sync.Map // *App -> func(args ...string) (string, error)

func reserveWire(a *App, c *gateway.Client) {
	if c == nil {
		reserveRunners.Delete(a)
		return
	}
	reserveRunners.Store(a, func(args ...string) (string, error) { return c.Run(args, nil) })
}

// reserveSetRunner installs a fake gateway CLI (tests).
func reserveSetRunner(a *App, f func(args ...string) (string, error)) {
	if f == nil {
		reserveRunners.Delete(a)
		return
	}
	reserveRunners.Store(a, f)
}

func (a *App) reserveRun(args ...string) (string, error) {
	f, ok := reserveRunners.Load(a)
	if !ok {
		return "", fmt.Errorf("gateway not wired")
	}
	return f.(func(args ...string) (string, error))(args...)
}

type reserveWindow struct {
	Name     string    `json:"name"`
	Used     float64   `json:"used"`
	Owner    float64   `json:"owner"`
	Buyer    float64   `json:"buyer"`
	ResetsAt time.Time `json:"resetsAt"`
}

type reserveReport struct {
	Percent  int  `json:"percent"`
	Off      bool `json:"off"`
	Accounts []struct {
		User    string          `json:"user"`
		Windows []reserveWindow `json:"windows"`
	} `json:"accounts"`
}

func (a *App) reserveReport() (*reserveReport, error) {
	out, err := a.reserveRun("reserve", "--json")
	if err != nil {
		return nil, err
	}
	var rep reserveReport
	if err := json.Unmarshal([]byte(strings.TrimSpace(out)), &rep); err != nil {
		return nil, err
	}
	return &rep, nil
}

// reserveSyncOwners marks each user's gateway key as owner use or not.
func (a *App) reserveSyncOwners(ctx context.Context) error {
	rows, err := a.Store.Rows(ctx, "SELECT g.key_id AS key_id, "+
		"(EXISTS (SELECT 1 FROM market_seats m WHERE m.user_id=g.user_id) OR "+
		"EXISTS (SELECT 1 FROM payment_orders p WHERE p.user_id=g.user_id AND p.state='applied') OR "+
		"EXISTS (SELECT 1 FROM invites i WHERE i.user_id=g.user_id AND i.kind='invite')) AS buyer "+
		"FROM gateway_keys g WHERE g.key_id IS NOT NULL AND g.key_id!=''")
	if err != nil {
		return err
	}
	for _, r := range rows {
		id := pyStr(r["key_id"])
		on := "on"
		if truthy(r["buyer"]) {
			on = "off"
		}
		if _, err := a.reserveRun("gateway-key", "owner", id, on); err != nil {
			return err
		}
	}
	return nil
}

// reserveWindowLabel names a subscription window in plain words.
func reserveWindowLabel(name string, en bool) string {
	n := strings.ToLower(name)
	switch {
	case strings.HasPrefix(n, "5 hour"):
		return map[bool]string{true: "5 hours", false: "5 小时"}[en]
	case strings.HasPrefix(n, "7 day"):
		return map[bool]string{true: "Week", false: "每周"}[en]
	}
	return name
}

// reserveContext adds the reserve setting and the owner/buyer bars. Nothing
// is added when the gateway cannot answer.
func (a *App) reserveContext(r *http.Request, ctx map[string]any) {
	rep, err := a.reserveReport()
	if err != nil {
		return
	}
	en := a.lang(r) == "en"
	bars := []any{}
	warn := false
	for _, acct := range rep.Accounts {
		for _, w := range acct.Windows {
			reset := ""
			if !w.ResetsAt.IsZero() {
				reset = w.ResetsAt.Local().Format("01-02 15:04")
			}
			hot := w.Used >= reserveWarnPercent
			warn = warn || hot
			bars = append(bars, map[string]any{"account": acct.User, "label": reserveWindowLabel(w.Name, en),
				"used": int(w.Used + 0.5), "owner": fmt.Sprintf("%.1f", w.Owner), "buyer": fmt.Sprintf("%.1f", w.Buyer),
				"owner_pct": int(w.Owner + 0.5), "buyer_pct": int(w.Buyer + 0.5), "reset": reset, "hot": hot})
		}
	}
	ctx["reserve"] = map[string]any{"percent": rep.Percent, "off": rep.Off, "bars": bars, "warn": warn}
}

func init() {
	registerRoutes(route{methods("POST"), exact("/admin/settings/reserve"), (*App).admReserveSave})
}

// POST /admin/settings/reserve  percent=<1-100> | off=1
func (a *App) admReserveSave(_ http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
	s, resp := a.needAdmin(r)
	if resp != nil {
		return resp, nil
	}
	form, err := a.admForm(r, s)
	if err != nil {
		return nil, err
	}
	ctx := r.Context()
	arg := "off"
	if form.str("off") != "1" {
		n, err := strconv.Atoi(strings.TrimSpace(strings.TrimSuffix(form.str("percent"), "%")))
		if err != nil || n < 1 || n > 100 {
			return a.redirect("/admin/settings", s, "", a.nodeText(r, "自用上限请填 1 到 100 之间的数字。", "Enter a number from 1 to 100.")), nil
		}
		arg = strconv.Itoa(n)
	}
	if _, err := a.reserveRun("reserve", arg); err != nil {
		return a.redirect("/admin/settings", s, "", a.nodeText(r, "网关暂时无法保存，原设置已保留。", "The gateway could not save it; the old setting is kept.")), nil
	}
	if err := a.reserveSyncOwners(ctx); err != nil {
		return a.redirect("/admin/settings", s, "", a.nodeText(r, "已保存，但部分 Key 未能标记，请稍后再保存一次。", "Saved, but some keys could not be marked. Save again later.")), nil
	}
	if err := a.audit(ctx, nil, actorOf(s), "settings.reserve", arg, ""); err != nil {
		return nil, err
	}
	msg := a.nodeText(r, "自用额度上限已关闭。", "The owner limit is off.")
	if arg != "off" {
		msg = a.nodeText(r, "自用额度上限已设为 "+arg+"%。", "Owner use now stops at "+arg+"%.")
	}
	return a.redirect("/admin/settings", s, msg, ""), nil
}

// ReserveKeepSynced marks owner keys now and then hourly, so users added
// later are counted on the right side.
func ReserveKeepSynced(ctx context.Context, a *App) {
	go func() {
		t := time.NewTicker(time.Hour)
		defer t.Stop()
		for {
			if _, ok := reserveRunners.Load(a); ok {
				_ = a.reserveSyncOwners(ctx)
			}
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
		}
	}()
}

// userAPIAccess reports the platform admin's grant for API calls from
// outside the workspace (set at the main-site sign-in; missing = no).
func (a *App) userAPIAccess(ctx context.Context, uid int64) bool {
	v, ok, err := a.Store.KVGet(ctx, modproxy.APIAccessKey(uid))
	return err == nil && ok && v == "1"
}
