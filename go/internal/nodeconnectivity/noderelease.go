package connectivity

import "regexp"

// NodeRelease is the node's software version and the result of its last
// automatic update, sent as "node_release" with the node-config exchange
// (owner 2026-11-14 「做自动更新」; the centre's 我的节点 shows it):
//
//	"node_release":{"version":"1.0.5","auto_update":true
//	  [,"last":{"result":"updated|rolled_back|failed","from":"1.0.4",
//	    "to":"1.0.5","at":<unix>,"reason":"<code>"}]}
//
// An older centre refuses the key (400); the agent then sends none for
// 30 minutes (agent/nodeconfig.go), like ide_hosts.
type NodeRelease struct {
	Version    string
	AutoUpdate bool
	Last       *NodeUpdateResult
}

// NodeUpdateResult is one automatic update attempt.
type NodeUpdateResult struct {
	Result, From, To, Reason string
	At                       int64
}

var (
	releaseVersionRe = regexp.MustCompile(`^[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,6}$`)
	releaseReasonRe  = regexp.MustCompile(`^[a-z_]{0,40}$`)
	releaseResults   = map[string]bool{"updated": true, "rolled_back": true, "failed": true}
)

// ValidNodeRelease reports whether r may be sent.
func ValidNodeRelease(r *NodeRelease) bool {
	if r == nil || !releaseVersionRe.MatchString(r.Version) {
		return false
	}
	if l := r.Last; l != nil {
		if !releaseResults[l.Result] || !releaseVersionRe.MatchString(l.From) || !releaseVersionRe.MatchString(l.To) ||
			!releaseReasonRe.MatchString(l.Reason) || l.At < 0 || l.At > 1<<40 {
			return false
		}
	}
	return true
}

func (r *NodeRelease) payload() map[string]any {
	out := map[string]any{"version": r.Version, "auto_update": r.AutoUpdate}
	if l := r.Last; l != nil {
		out["last"] = map[string]any{"result": l.Result, "from": l.From, "to": l.To, "at": l.At, "reason": l.Reason}
	}
	return out
}
