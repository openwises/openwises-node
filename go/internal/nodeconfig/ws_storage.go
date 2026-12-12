package nodeconfig

// ws_storage.go — cloud storage per account per node (go-centre-94,
// docs/go-centre-94-storage-hygiene.md §2-§4; node 1.0.30).
//
//   - The workspace report may carry, per seat, "storage":{"used","trash",
//     "quota","level"} and, per node, "disk":{"total","free","nearly_full"}
//     (both optional; parseWorkspaces). The seat storage is stored with the
//     seat's workspace row; the disk in node_ws_disk, whose since marks the
//     start of a nearly-full episode (the 「节点磁盘快满」 admin alert).
//   - Centre admin quota overrides (op nodeadmin.ws_quota) are kept per
//     (node, buyer ref) in node_ws_quota and sent in the node-config document
//     as "ws_quotas" to nodes at WSQuotaNodeVersion or newer. A reset (null)
//     stays on the wire until the node applied a document that carried it
//     (sent_rev = the first rev that carried it), then the row goes (a kept null would undo the node owner's own
//     override at every later config change).
//   - Nothing here deletes a file: the node never deletes on its own either.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"regexp"
	"sort"
	"strconv"
)

// WSStorageSchema is the additive DDL (applied with Schema).
var WSStorageSchema = []string{
	`CREATE TABLE IF NOT EXISTS node_ws_disk(instance_id TEXT PRIMARY KEY,total INTEGER NOT NULL,free INTEGER NOT NULL,nearly_full INTEGER NOT NULL,since INTEGER NOT NULL,updated INTEGER NOT NULL)`,
	`CREATE TABLE IF NOT EXISTS node_ws_quota(instance_id TEXT NOT NULL,buyer_ref TEXT NOT NULL,quota_bytes INTEGER NOT NULL,is_default INTEGER NOT NULL,actor TEXT NOT NULL,set_at INTEGER NOT NULL,sent_rev INTEGER NOT NULL DEFAULT 0,PRIMARY KEY(instance_id,buyer_ref))`,
}

func init() { Schema = append(Schema, WSStorageSchema...) }

// WSQuotaNodeVersion is the first node release that reads "ws_quotas".
const WSQuotaNodeVersion = "1.0.30"

// WSQuotaMax caps one quota (1 PiB, the node's own limit).
const WSQuotaMax = int64(1) << 50

// MaxWSQuotas caps the "ws_quotas" list of one document.
const MaxWSQuotas = 10000

// maxReportBytes caps reported byte counts (2^53, exact in JSON numbers).
const maxReportBytes = int64(1) << 53

// Storage levels (warn at 80 % of the quota, trash counted).
const (
	StorageOK   = "ok"
	StorageWarn = "warn"
	StorageOver = "over"
)

// SeatStorage is one account's storage on a node, as reported with a seat.
type SeatStorage struct {
	Used  int64  `json:"used"`
	Trash int64  `json:"trash"`
	Quota int64  `json:"quota"` // 0 = no quota
	Level string `json:"level"`
}

// WorkspaceDisk is the node's workspace file system.
type WorkspaceDisk struct {
	Total      int64 `json:"total"`
	Free       int64 `json:"free"`
	NearlyFull bool  `json:"nearly_full"`
}

func byteCount(v any) (int64, bool) {
	n, ok := asInt(v)
	return n, ok && n >= 0 && n <= maxReportBytes
}

func parseSeatStorage(v any) (*SeatStorage, bool) {
	m, ok := v.(map[string]any)
	if !ok || !exactKeys(m, "used", "trash", "quota", "level") {
		return nil, false
	}
	used, ok1 := byteCount(m["used"])
	trash, ok2 := byteCount(m["trash"])
	quota, ok3 := byteCount(m["quota"])
	level, ok4 := m["level"].(string)
	if !ok1 || !ok2 || !ok3 || !ok4 || (level != StorageOK && level != StorageWarn && level != StorageOver) {
		return nil, false
	}
	return &SeatStorage{Used: used, Trash: trash, Quota: quota, Level: level}, true
}

func parseWorkspaceDisk(v any) (*WorkspaceDisk, bool) {
	m, ok := v.(map[string]any)
	if !ok || !exactKeys(m, "total", "free", "nearly_full") {
		return nil, false
	}
	total, ok1 := byteCount(m["total"])
	free, ok2 := byteCount(m["free"])
	full, ok3 := m["nearly_full"].(bool)
	if !ok1 || !ok2 || !ok3 || free > total {
		return nil, false
	}
	return &WorkspaceDisk{Total: total, Free: free, NearlyFull: full}, true
}

// recordWorkspaceDisk stores the node's disk; since is kept while the
// nearly-full state does not change (one alert per episode).
func recordWorkspaceDisk(c ChannelConn, req *Request, now int64) error {
	if req.Workspaces == nil || req.Workspaces.Disk == nil {
		return nil
	}
	d := req.Workspaces.Disk
	full := int64(0)
	if d.NearlyFull {
		full = 1
	}
	since := now
	rows, err := c.Query(`SELECT nearly_full,since FROM node_ws_disk WHERE instance_id=?`, req.InstanceID)
	if err != nil {
		return err
	}
	if len(rows) == 1 && rowInt(rows[0], "nearly_full") == full {
		since = rowInt(rows[0], "since")
	}
	_, err = c.Exec(`INSERT INTO node_ws_disk(instance_id,total,free,nearly_full,since,updated) VALUES(?,?,?,?,?,?)
ON CONFLICT(instance_id) DO UPDATE SET total=excluded.total,free=excluded.free,nearly_full=excluded.nearly_full,since=excluded.since,updated=excluded.updated`,
		req.InstanceID, d.Total, d.Free, full, since, now)
	return err
}

// SeatStorageOf returns the latest storage report by seat ref (fresh
// workspace reports only; a seat without one is missing).
func (s *Service) SeatStorageOf(refs []string) map[string]SeatStorage {
	out := map[string]SeatStorage{}
	for _, ref := range refs {
		var doc string
		var updated int64
		if err := s.DB.QueryRow(`SELECT doc,updated FROM node_seat_workspace WHERE seat_ref=?`, ref).Scan(&doc, &updated); err != nil || s.now()-updated > WorkspaceFresh {
			continue
		}
		var w SeatWorkspace
		if json.Unmarshal([]byte(doc), &w) == nil && w.Storage != nil {
			out[ref] = *w.Storage
		}
	}
	return out
}

// Quota override refusals.
var (
	ErrWSQuotaValue = errors.New("invalid_quota")
	ErrWSQuotaRef   = errors.New("invalid_buyer_ref")
)

var buyerRefRe = regexp.MustCompile(`^cb_[0-9a-f]{24}$`)

// WSQuota is one centre override (Default = back to the node default).
type WSQuota struct {
	BuyerRef string
	Bytes    int64
	Default  bool
}

// SetWSQuota stores the centre override of buyerRef on instanceID (bytes
// nil = back to the node default) and audits it in the same transaction.
// The ref must belong to that node (market_buyers).
func (s *Service) SetWSQuota(ctx context.Context, instanceID, buyerRef string, bytes *int64, actor string) error {
	if !instanceRe.MatchString(instanceID) {
		return ErrOverrideNode
	}
	if actor == "" || !validOverrideText(actor, 200) {
		return ErrOverrideActor
	}
	if !buyerRefRe.MatchString(buyerRef) {
		return ErrWSQuotaRef
	}
	if bytes != nil && (*bytes < 0 || *bytes > WSQuotaMax) {
		return ErrWSQuotaValue
	}
	now := s.now()
	return s.tx(func(tx *sql.Tx) error {
		var n int64
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM market_buyers WHERE instance_id=? AND buyer_ref=?`, instanceID, buyerRef).Scan(&n); err != nil {
			return err
		}
		if n == 0 {
			return ErrWSQuotaRef
		}
		val, def, label := int64(0), int64(1), "default"
		if bytes != nil {
			val, def, label = *bytes, 0, strconv.FormatInt(*bytes, 10)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO node_ws_quota(instance_id,buyer_ref,quota_bytes,is_default,actor,set_at) VALUES(?,?,?,?,?,?)
 ON CONFLICT(instance_id,buyer_ref) DO UPDATE SET quota_bytes=excluded.quota_bytes,is_default=excluded.is_default,actor=excluded.actor,set_at=excluded.set_at,sent_rev=0`,
			instanceID, buyerRef, val, def, actor, now); err != nil {
			return err
		}
		return Audit(ctx, tx, actor, "node.ws_quota:"+instanceID+":"+buyerRef+":"+label, now)
	})
}

// WSQuotasOf lists instanceID's centre overrides, by buyer ref.
func (s *Service) WSQuotasOf(instanceID string) map[string]WSQuota {
	out := map[string]WSQuota{}
	rows, err := s.DB.Query(`SELECT buyer_ref,quota_bytes,is_default FROM node_ws_quota WHERE instance_id=?`, instanceID)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var q WSQuota
		var def int64
		if rows.Scan(&q.BuyerRef, &q.Bytes, &def) == nil {
			q.Default = def != 0
			out[q.BuyerRef] = q
		}
	}
	return out
}

// wsQuotasDoc is the "ws_quotas" list for the node document (nil = do not
// send the key: an older node, or no override).
func wsQuotasDoc(c ChannelConn, instanceID string) ([]any, error) {
	vrows, err := c.Query(`SELECT version FROM node_release WHERE instance_id=?`, instanceID)
	if err != nil && !missingTable(err) {
		return nil, err
	}
	if len(vrows) != 1 {
		return nil, nil
	}
	if v := rowStr(vrows[0], "version"); v != WSQuotaNodeVersion && !VersionNewer(v, WSQuotaNodeVersion) {
		return nil, nil
	}
	rows, err := c.Query(`SELECT buyer_ref,quota_bytes,is_default FROM node_ws_quota WHERE instance_id=? ORDER BY buyer_ref LIMIT ?`, instanceID, MaxWSQuotas)
	if err != nil {
		if missingTable(err) {
			return nil, nil
		}
		return nil, err
	}
	if len(rows) == 0 {
		return nil, nil
	}
	list := make([]any, 0, len(rows))
	for _, r := range rows {
		var q any
		if rowInt(r, "is_default") == 0 {
			q = rowInt(r, "quota_bytes")
		}
		list = append(list, map[string]any{"buyer_ref": rowStr(r, "buyer_ref"), "quota_bytes": q})
	}
	sort.SliceStable(list, func(i, j int) bool {
		return list[i].(map[string]any)["buyer_ref"].(string) < list[j].(map[string]any)["buyer_ref"].(string)
	})
	return list, nil
}

// pruneAppliedWSQuotaResets drops resets the node has applied (it reports
// a rev at or after the first rev that carried them).
func pruneAppliedWSQuotaResets(c ChannelConn, instanceID string, applied int64) error {
	if applied <= 0 {
		return nil
	}
	_, err := c.Exec(`DELETE FROM node_ws_quota WHERE instance_id=? AND is_default=1 AND sent_rev>0 AND sent_rev<=?`, instanceID, applied)
	if err != nil && missingTable(err) {
		return nil
	}
	return err
}

// markWSQuotaResetsSent records the rev that first carries each reset.
func markWSQuotaResetsSent(c ChannelConn, instanceID string, rev int64) error {
	_, err := c.Exec(`UPDATE node_ws_quota SET sent_rev=? WHERE instance_id=? AND is_default=1 AND sent_rev=0`, rev, instanceID)
	if err != nil && missingTable(err) {
		return nil
	}
	return err
}

// DiskState is a node's latest workspace disk report.
type DiskState struct {
	Total, Free, Since, Updated int64
	NearlyFull                  bool
}

// WorkspaceDiskOf returns the node's latest disk report (ok false = none).
func (s *Service) WorkspaceDiskOf(instanceID string) (DiskState, bool) {
	var d DiskState
	var full int64
	if err := s.DB.QueryRow(`SELECT total,free,nearly_full,since,updated FROM node_ws_disk WHERE instance_id=?`, instanceID).Scan(&d.Total, &d.Free, &full, &d.Since, &d.Updated); err != nil {
		return d, false
	}
	d.NearlyFull = full != 0
	return d, true
}
