package nodeconfig

// update_check.go — 「立即检查更新」 from the centre admin (B2,
// 2026-11-21). The node's own admin already has 「立即检查」 (it leaves
// <data>/node-update/check-now for the openwises-node-update-now.path
// unit). The centre asks for the same check through the config
// document, but only from nodes that say they understand it: a node
// lists "update_check" in the optional request key "caps"; older nodes
// check the document keys exactly and never get the new key.
//
//	request  {…,"caps":["update_check"]}
//	document {…,"update_check":{"at":<unix of the admin request>}}
//
// The node runs the check once for every new "at" (it remembers the last
// one it handled). The key stays in the document after a request, so a
// node that restarts sees the same "at" again and does nothing.

import (
	"context"
	"strings"
)

// UpdateCheckSchema holds the admin requests and each node's declared
// capabilities.
var UpdateCheckSchema = []string{
	`CREATE TABLE IF NOT EXISTS node_update_checks(instance_id TEXT PRIMARY KEY,requested_at INTEGER NOT NULL,actor TEXT NOT NULL)`,
	`CREATE TABLE IF NOT EXISTS node_caps(instance_id TEXT PRIMARY KEY,caps TEXT NOT NULL,updated INTEGER NOT NULL)`,
}

// CapUpdateCheck is the capability of a node that runs 「立即检查更新」
// requested from the centre.
const CapUpdateCheck = "update_check"

var knownCaps = map[string]bool{CapUpdateCheck: true, CapRelayLegs: true, CapSeatPolicy: true, CapUpstreamState: true, CapUpstreamSpend: true, CapSeatActivity: true, CapMethods: true, CapSeatIsoOK: true, CapSeatIsoDegraded: true, CapLatencyProbe: true, CapOwnerRebind: true, CapRevokeRefunded: true}

// CapRevokeRefunded: the agent reads "refunded" on revoke orders
// (seatcheckout delivery.go; agent 1.0.27).
const CapRevokeRefunded = "revoke_refunded"

// parseCaps validates the optional capability list: known names only, at
// most 16, no duplicates. Unknown names are ignored (a newer node may
// know more); a malformed list is dropped.
func parseCaps(v any) ([]string, bool) {
	list, ok := v.([]any)
	if !ok || len(list) > 16 {
		return nil, false
	}
	seen := map[string]bool{}
	out := []string{}
	for _, x := range list {
		s, ok := x.(string)
		if !ok || len(s) > 40 {
			return nil, false
		}
		if knownCaps[s] && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out, true
}

func hasCap(caps []string, c string) bool {
	for _, x := range caps {
		if x == c {
			return true
		}
	}
	return false
}

// recordCaps stores what the node declared (only when it sent "caps").
func recordCaps(c ChannelConn, req *Request, now int64) error {
	if req.Caps == nil {
		return nil
	}
	_, err := c.Exec(`INSERT INTO node_caps(instance_id,caps,updated) VALUES(?,?,?)
ON CONFLICT(instance_id) DO UPDATE SET caps=excluded.caps,updated=excluded.updated`, req.InstanceID, strings.Join(req.Caps, ","), now)
	if err != nil && missingTable(err) {
		return nil
	}
	return err
}

// updateCheckAt is the pending admin request time for a node that
// declared CapUpdateCheck in this request (0 = none or not supported).
func updateCheckAt(c ChannelConn, req *Request) (int64, error) {
	if !hasCap(req.Caps, CapUpdateCheck) {
		return 0, nil
	}
	rows, err := c.Query(`SELECT requested_at FROM node_update_checks WHERE instance_id=?`, req.InstanceID)
	if err != nil {
		if missingTable(err) {
			return 0, nil
		}
		return 0, err
	}
	if len(rows) != 1 {
		return 0, nil
	}
	return rowInt(rows[0], "requested_at"), nil
}

// UpdateCheckState is what the admin page shows for one node.
type UpdateCheckState struct {
	Supported   bool
	RequestedAt int64
}

// UpdateCheckOf reads the node's declared support and its last request.
func UpdateCheckOf(q Querier, instanceID string) UpdateCheckState {
	var st UpdateCheckState
	var caps string
	if q.QueryRowContext(context.Background(), `SELECT caps FROM node_caps WHERE instance_id=?`, instanceID).Scan(&caps) == nil {
		st.Supported = hasCap(strings.Split(caps, ","), CapUpdateCheck)
	}
	_ = q.QueryRowContext(context.Background(), `SELECT requested_at FROM node_update_checks WHERE instance_id=?`, instanceID).Scan(&st.RequestedAt)
	return st
}
