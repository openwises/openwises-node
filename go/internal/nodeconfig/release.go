package nodeconfig

// release.go — each node's software version and its last automatic
// update (owner 2026-11-14 「做自动更新」). The node agent (v9+) sends
//
//	"node_release":{"version":"1.0.5","auto_update":true
//	  [,"last":{"result":"updated|rolled_back|failed","from":"1.0.4",
//	    "to":"1.0.5","at":<unix>,"reason":"<code>"}]}
//
// with its node-config exchange; 我的节点 shows the version, a
// 「有新版本」 badge while the served release (latest.json) is newer, and
// the last update. A malformed report is dropped, never allowed to stop
// the node's plans and prices from arriving.

import (
	"encoding/json"
	"regexp"
	"strconv"
	"strings"
)

// NodeReleaseSchema holds the last report of each node.
const NodeReleaseSchema = `CREATE TABLE IF NOT EXISTS node_release(instance_id TEXT PRIMARY KEY,version TEXT NOT NULL,
    auto_update INTEGER NOT NULL DEFAULT 1,last TEXT NOT NULL DEFAULT '',updated INTEGER NOT NULL)`

// NodeRelease is one node's report.
type NodeRelease struct {
	Version    string            `json:"version"`
	AutoUpdate bool              `json:"auto_update"`
	Last       *NodeUpdateResult `json:"last,omitempty"`
	Updated    int64             `json:"-"`
}

// NodeUpdateResult is one automatic update attempt.
type NodeUpdateResult struct {
	Result string `json:"result"`
	From   string `json:"from"`
	To     string `json:"to"`
	At     int64  `json:"at"`
	Reason string `json:"reason"`
}

var (
	releaseVersionRe = regexp.MustCompile(`^[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,6}$`)
	releaseReasonRe  = regexp.MustCompile(`^[a-z_]{0,40}$`)
	releaseResults   = map[string]bool{"updated": true, "rolled_back": true, "failed": true}
)

func parseNodeRelease(v any) (*NodeRelease, bool) {
	obj, ok := v.(map[string]any)
	if !ok || len(obj) > 3 {
		return nil, false
	}
	ver, ok1 := obj["version"].(string)
	auto, ok2 := obj["auto_update"].(bool)
	if !ok1 || !ok2 || !releaseVersionRe.MatchString(ver) {
		return nil, false
	}
	out := &NodeRelease{Version: ver, AutoUpdate: auto}
	if lv, has := obj["last"]; has {
		l, ok := lv.(map[string]any)
		if !ok || len(l) != 5 {
			return nil, false
		}
		r := &NodeUpdateResult{}
		r.Result, _ = l["result"].(string)
		r.From, _ = l["from"].(string)
		r.To, _ = l["to"].(string)
		r.Reason, _ = l["reason"].(string)
		at, okAt := asInt(l["at"])
		if !okAt || at < 0 || at > 1<<40 || !releaseResults[r.Result] || !releaseVersionRe.MatchString(r.From) ||
			!releaseVersionRe.MatchString(r.To) || !releaseReasonRe.MatchString(r.Reason) {
			return nil, false
		}
		r.At = at
		out.Last = r
	} else if len(obj) != 2 {
		return nil, false
	}
	return out, true
}

func recordNodeRelease(c ChannelConn, req *Request, now int64) error {
	r := req.Release
	if r == nil {
		return nil
	}
	last := ""
	if r.Last != nil {
		raw, _ := json.Marshal(r.Last)
		last = string(raw)
	}
	auto := 0
	if r.AutoUpdate {
		auto = 1
	}
	_, err := c.Exec(`INSERT INTO node_release(instance_id,version,auto_update,last,updated) VALUES(?,?,?,?,?)
ON CONFLICT(instance_id) DO UPDATE SET version=excluded.version,auto_update=excluded.auto_update,last=excluded.last,updated=excluded.updated`,
		req.InstanceID, r.Version, auto, last, now)
	if err != nil && missingTable(err) {
		return nil
	}
	return err
}

// NodeReleaseOf is the node's last report (nil = none).
func (s *Service) NodeReleaseOf(instanceID string) *NodeRelease {
	var ver, last string
	var auto, updated int64
	if err := s.DB.QueryRow(`SELECT version,auto_update,last,updated FROM node_release WHERE instance_id=?`, instanceID).Scan(&ver, &auto, &last, &updated); err != nil {
		return nil
	}
	out := &NodeRelease{Version: ver, AutoUpdate: auto != 0, Updated: updated}
	if last != "" {
		var l NodeUpdateResult
		if json.Unmarshal([]byte(last), &l) == nil {
			out.Last = &l
		}
	}
	return out
}

// LatestVersion is the served node release ("" = unknown).
func (s *Service) LatestVersion() string {
	if s.Latest == nil {
		return ""
	}
	return s.Latest()
}

// VersionNewer reports whether a is newer than b (N.N.N).
func VersionNewer(a, b string) bool {
	if !releaseVersionRe.MatchString(a) || !releaseVersionRe.MatchString(b) {
		return false
	}
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < 3; i++ {
		x, _ := strconv.Atoi(pa[i])
		y, _ := strconv.Atoi(pb[i])
		if x != y {
			return x > y
		}
	}
	return false
}

// UpdateReasonText is the owner-facing words for an update reason code.
func UpdateReasonText(lang, code string) string {
	zh, en := "", ""
	switch code {
	case "units":
		zh, en = "服务未能启动", "a service did not start"
	case "healthz":
		zh, en = "节点网页无响应", "the node web did not answer"
	case "proof":
		zh, en = "连接检查未通过", "the connection check failed"
	case "agent":
		zh, en = "节点未能重新连上平台", "the node did not reconnect to the platform"
	case "modproxy":
		zh, en = "接口未按预期拒绝无密钥请求", "the API did not refuse a request without a key"
	case "install":
		zh, en = "安装步骤出错", "an install step failed"
	case "download":
		zh, en = "下载失败", "the download failed"
	case "signature":
		zh, en = "签名校验未通过", "the signature check failed"
	case "rollback_failed":
		zh, en = "回滚后仍有问题，请登录服务器检查", "problems remain after the rollback; check the server"
	default:
		zh, en = code, code
	}
	if lang == "en" {
		return en
	}
	return zh
}
