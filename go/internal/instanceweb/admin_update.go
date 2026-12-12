package instanceweb

// admin_update.go — 设置 → 「自动更新」 (owner 2026-11-14 「做自动更新」).
//
// The root updater (node.sh --auto-update, a systemd timer installed by
// node.sh) and this page meet in <data dir>/node-update/:
//
//	settings.json  this page: {"schema_version":1,"enabled":true,
//	               "window_start":"03:00","window_end":"05:00"} (node-local)
//	check-now      this page, for 「立即检查」 (a root .path unit starts the
//	               check; the updater removes the file)
//	status.json    the updater: {"schema_version":1,"installed":true,
//	               "current":"1.0.5","running":false,"check":{"at":N,
//	               "result":"up_to_date|update|not_connected|download|
//	               signature|skipped","latest":"1.0.5"},"last":{"result":
//	               "updated|rolled_back|failed","from","to","at","reason"}}
//
// A node without status.json (hand-migrated layouts such as the pilot
// nodes, or before node.sh 1.0.5 ran) shows that automatic updates are not
// available here; the container edition updates with a new image.

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

func init() {
	registerRoutes(route{methods("POST"), exact("/admin/settings/auto-update"), (*App).admAutoUpdate})
	registerRoutes(route{methods("POST"), exact("/admin/settings/auto-update/check"), (*App).admAutoUpdateCheck})
}

var hhmmRe = regexp.MustCompile(`^([01][0-9]|2[0-3]):[0-5][0-9]$`)

type updateSettings struct {
	SchemaVersion int    `json:"schema_version"`
	Enabled       bool   `json:"enabled"`
	WindowStart   string `json:"window_start"`
	WindowEnd     string `json:"window_end"`
}

type updateStatus struct {
	SchemaVersion int    `json:"schema_version"`
	Installed     bool   `json:"installed"`
	Mode          string `json:"mode"`
	Current       string `json:"current"`
	Running       bool   `json:"running"`
	Check         *struct {
		At     int64  `json:"at"`
		Result string `json:"result"`
		Latest string `json:"latest"`
	} `json:"check"`
	Last *struct {
		Result string `json:"result"`
		From   string `json:"from"`
		To     string `json:"to"`
		At     int64  `json:"at"`
		Reason string `json:"reason"`
	} `json:"last"`
}

func (a *App) updateDir() string { return filepath.Join(a.Settings.DataDir, "node-update") }

func readSmallJSON(path string, v any) bool {
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() || st.Size() > 16384 {
		return false
	}
	raw, err := os.ReadFile(path)
	return err == nil && json.Unmarshal(raw, v) == nil
}

func (a *App) updateSettings() updateSettings {
	s := updateSettings{SchemaVersion: 1, Enabled: true, WindowStart: "03:00", WindowEnd: "05:00"}
	var f updateSettings
	if readSmallJSON(filepath.Join(a.updateDir(), "settings.json"), &f) && f.SchemaVersion == 1 {
		s.Enabled = f.Enabled
		if hhmmRe.MatchString(f.WindowStart) && hhmmRe.MatchString(f.WindowEnd) && f.WindowStart < f.WindowEnd {
			s.WindowStart, s.WindowEnd = f.WindowStart, f.WindowEnd
		}
	}
	return s
}

func writeFileAtomic(dir, name string, data []byte) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".web-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), filepath.Join(dir, name))
}

// updateReasonText: plain words for the updater's reason codes.
func updateReasonText(en bool, code string) string {
	words := map[string][2]string{
		"units":           {"服务未能启动", "a service did not start"},
		"healthz":         {"节点网页无响应", "the node web did not answer"},
		"proof":           {"连接检查未通过", "the connection check failed"},
		"agent":           {"节点未能重新连上平台", "the node did not reconnect to the platform"},
		"modproxy":        {"接口未按预期拒绝无密钥请求", "the API did not refuse a request without a key"},
		"install":         {"安装步骤出错", "an install step failed"},
		"download":        {"下载失败", "the download failed"},
		"signature":       {"签名校验未通过", "the signature check failed"},
		"rollback_failed": {"回滚后仍有问题，请登录服务器检查", "problems remain after the rollback; check the server"},
		"not_connected":   {"节点尚未连接平台", "the node is not connected to the platform"},
		"skipped":         {"此版本曾回滚，每日检查跳过；可点「立即检查」再试", "this version was rolled back before; the daily check skips it (use Check now to try again)"},
	}
	w, ok := words[code]
	if !ok {
		return code
	}
	if en {
		return w[1]
	}
	return w[0]
}

func updateTime(ts int64) string {
	if ts <= 0 {
		return ""
	}
	return time.Unix(ts, 0).Local().Format("2006-01-02 15:04")
}

// autoUpdateContext adds the 「自动更新」 card's values to the settings hub.
func (a *App) autoUpdateContext(r *http.Request, ctx map[string]any) {
	en := a.lang(r) == "en"
	t := func(zh, e string) string {
		if en {
			return e
		}
		return zh
	}
	var st updateStatus
	ok := readSmallJSON(filepath.Join(a.updateDir(), "status.json"), &st) && st.SchemaVersion == 1
	set := a.updateSettings()
	ctx["au_on"] = set.Enabled
	ctx["au_start"], ctx["au_end"] = set.WindowStart, set.WindowEnd
	switch {
	case ok && st.Mode == "container":
		ctx["au_state"] = "container"
	case ok && st.Installed:
		ctx["au_state"] = "ready"
	default:
		ctx["au_state"] = "unavailable"
	}
	if !ok {
		return
	}
	ctx["au_current"] = st.Current
	ctx["au_running"] = st.Running
	if c := st.Check; c != nil && c.At > 0 {
		line := updateTime(c.At) + " · "
		switch c.Result {
		case "up_to_date":
			line += t("已是最新版本", "Up to date")
		case "update":
			line += t("发现新版本 ", "New version ") + c.Latest
		default:
			line += t("未完成：", "Not done: ") + updateReasonText(en, c.Result)
		}
		ctx["au_check"] = line
	}
	if l := st.Last; l != nil && l.At > 0 {
		word := t("成功", "Succeeded")
		switch l.Result {
		case "rolled_back":
			word = t("已回滚", "Rolled back")
		case "failed":
			word = t("未完成", "Not done")
		}
		line := l.To + " · " + updateTime(l.At) + " · " + word
		if l.Result != "updated" && l.Reason != "" {
			line += t("（", " (") + updateReasonText(en, l.Reason) + t("）", ")")
		}
		ctx["au_last"] = line
		ctx["au_last_bad"] = l.Result != "updated"
	}
}

// POST /admin/settings/auto-update  on=1|0  window_start, window_end (HH:MM)
func (a *App) admAutoUpdate(_ http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
	s, resp := a.needAdmin(r)
	if resp != nil {
		return resp, nil
	}
	form, err := a.admForm(r, s)
	if err != nil {
		return nil, err
	}
	set := a.updateSettings()
	if v := form.str("on"); v == "1" || v == "0" {
		set.Enabled = v == "1"
	}
	ws, we := strings.TrimSpace(form.str("window_start")), strings.TrimSpace(form.str("window_end"))
	if ws != "" || we != "" {
		if !hhmmRe.MatchString(ws) || !hhmmRe.MatchString(we) || ws >= we {
			return a.redirect("/admin/settings", s, "", a.nodeText(r, "更新时间段需要开始早于结束，例如 03:00 到 05:00。", "The update window must start before it ends, for example 03:00 to 05:00.")), nil
		}
		set.WindowStart, set.WindowEnd = ws, we
	}
	raw, _ := json.Marshal(set)
	if err := writeFileAtomic(a.updateDir(), "settings.json", append(raw, '\n')); err != nil {
		return nil, err
	}
	detail := map[bool]string{true: "on", false: "off"}[set.Enabled] + " " + set.WindowStart + "-" + set.WindowEnd
	if err := a.audit(r.Context(), nil, actorOf(s), "settings.auto_update", detail, ""); err != nil {
		return nil, err
	}
	msg := a.nodeText(r, "自动更新已关闭。", "Automatic updates are off.")
	if set.Enabled {
		msg = a.nodeText(r, "自动更新已开启，每天 "+set.WindowStart+"–"+set.WindowEnd+" 之间检查一次。", "Automatic updates are on: checked once a day between "+set.WindowStart+" and "+set.WindowEnd+".")
	}
	return a.redirect("/admin/settings", s, msg, ""), nil
}

// POST /admin/settings/auto-update/check  (「立即检查」)
func (a *App) admAutoUpdateCheck(_ http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
	s, resp := a.needAdmin(r)
	if resp != nil {
		return resp, nil
	}
	if _, err := a.admForm(r, s); err != nil {
		return nil, err
	}
	var st updateStatus
	if !readSmallJSON(filepath.Join(a.updateDir(), "status.json"), &st) || !st.Installed {
		return a.redirect("/admin/settings", s, "", a.nodeText(r, "这台节点不支持自动更新。", "Automatic updates are not available on this node.")), nil
	}
	if err := writeFileAtomic(a.updateDir(), "check-now", []byte(time.Now().UTC().Format(time.RFC3339)+"\n")); err != nil {
		return nil, err
	}
	if err := a.audit(r.Context(), nil, actorOf(s), "settings.auto_update", "check", ""); err != nil {
		return nil, err
	}
	return a.redirect("/admin/settings", s, a.nodeText(r, "已开始检查。有新版本会自动安装，几分钟后刷新本页查看结果。", "Checking now. A newer version installs itself; refresh this page in a few minutes to see the result."), ""), nil
}
