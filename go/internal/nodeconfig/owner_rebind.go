package nodeconfig

// owner_rebind.go — delivery of the centre-signed owner rebind after an
// admin node transfer (2026-11-27; spec docs/node-owner-rebind-spec.md,
// token format licensing/owner_rebind.go). portal.TransferNode writes one
// node_owner_rebinds row (state pending_rebind) in the transfer
// transaction; this file moves it along on the node's node-config
// exchanges. Nothing here runs for a node that did not declare
// CapOwnerRebind, and transfers only happen while node_transfer_enabled
// is on.
//
// Wire (additive, only for a node that sent "caps":[…,"owner_rebind"]):
//
//	request  [,"owner_rebind_ack":{"rebind_id":"…","status":"accepted|applied|failed","code":"…"}]
//	response [,"owner_rebind":"<token>"]          (state pending_rebind / acked)
//	         [,"owner_rebind_ack":{"rebind_id":"…","state":"…"}] (answer to an ack)
//	         "accepts" lists "owner_rebind"
//
// State machine (RebindNext):
//
//	pending_rebind --accepted--> acked --applied--> applied --config_applied--> done
//	pending_rebind|acked|applied --failed--> failed   (alert)
//	pending_rebind|acked|applied --expired--> expired (alert)
//	pending_rebind|acked|applied --redeployed--> done (code redeployed: the
//	     new owner deployed the node again; the old path still works)
//
// accepted: the agent verified the token and staged it; applied: the
// agent swapped its binding and refreshed its tokens as the new owner
// (the centre then bumps the node-config revision); config_applied: the
// node applied that revision. done, failed and expired are final.

import (
	"context"
	"database/sql"
	"regexp"

	"openwises/platform/internal/licensing"
)

// CapOwnerRebind is the capability of an agent that applies owner_rebind.
const CapOwnerRebind = "owner_rebind"

// Rebind states.
const (
	RebindPending = "pending_rebind"
	RebindAcked   = "acked"
	RebindApplied = "applied"
	RebindDone    = "done"
	RebindFailed  = "failed"
	RebindExpired = "expired"
)

// Rebind events.
const (
	RebindEvAccepted      = "accepted"
	RebindEvApplied       = "applied"
	RebindEvConfigApplied = "config_applied"
	RebindEvFailed        = "failed"
	RebindEvExpired       = "expired"
	RebindEvRedeployed    = "redeployed"
)

// RebindTTL is how long a rebind may take (7 days).
const RebindTTL = licensing.OwnerRebindMaxTTL

// OwnerRebindSchema is the additive DDL (catalogued in storage).
var OwnerRebindSchema = []string{
	`CREATE TABLE IF NOT EXISTS node_owner_rebinds(id TEXT PRIMARY KEY,transfer_id TEXT NOT NULL,instance_id TEXT NOT NULL,device_id TEXT NOT NULL,
    from_uid TEXT NOT NULL,from_order TEXT NOT NULL,from_license TEXT NOT NULL,to_uid TEXT NOT NULL,to_order TEXT NOT NULL,to_license TEXT NOT NULL,
    revision INTEGER NOT NULL,nonce TEXT NOT NULL UNIQUE,reason TEXT NOT NULL,issued_at INTEGER NOT NULL,expires_at INTEGER NOT NULL,state TEXT NOT NULL,
    code TEXT NOT NULL DEFAULT '',sent_at INTEGER NOT NULL DEFAULT 0,acked_at INTEGER NOT NULL DEFAULT 0,applied_at INTEGER NOT NULL DEFAULT 0,
    done_rev INTEGER NOT NULL DEFAULT 0,done_at INTEGER NOT NULL DEFAULT 0,updated INTEGER NOT NULL)`,
	`CREATE INDEX IF NOT EXISTS node_owner_rebinds_instance ON node_owner_rebinds(instance_id,state)`,
}

func init() { Schema = append(Schema, OwnerRebindSchema...) }

var rebindNext = map[string]map[string]string{
	RebindPending: {RebindEvAccepted: RebindAcked, RebindEvFailed: RebindFailed, RebindEvExpired: RebindExpired, RebindEvRedeployed: RebindDone},
	RebindAcked: {RebindEvAccepted: RebindAcked, RebindEvApplied: RebindApplied, RebindEvFailed: RebindFailed, RebindEvExpired: RebindExpired,
		RebindEvRedeployed: RebindDone},
	RebindApplied: {RebindEvApplied: RebindApplied, RebindEvConfigApplied: RebindDone, RebindEvFailed: RebindFailed, RebindEvExpired: RebindExpired,
		RebindEvRedeployed: RebindDone},
}

// RebindNext is the state after event in state (ok=false: not allowed;
// final states allow nothing).
func RebindNext(state, event string) (string, bool) {
	to, ok := rebindNext[state][event]
	return to, ok
}

// RebindOpen reports a state that still waits for the node.
func RebindOpen(state string) bool {
	return state == RebindPending || state == RebindAcked || state == RebindApplied
}

// RebindRow is one node_owner_rebinds row.
type RebindRow struct {
	ID, TransferID, InstanceID, DeviceID string
	From, To                             licensing.Binding
	Revision                             int64
	Nonce, Reason                        string
	IssuedAt, Expires                    int64
	State, Code                          string
	DoneRev                              int64
}

// Rebind turns the row into the signed message's content.
func (r RebindRow) Rebind() licensing.OwnerRebind {
	return licensing.OwnerRebind{RebindID: r.ID, Nonce: r.Nonce, From: r.From, To: r.To, Revision: r.Revision, IssuedAt: r.IssuedAt, Expires: r.Expires, Reason: r.Reason}
}

// InsertOwnerRebind stores r as pending_rebind and audits
// node.owner_rebind.sent (no token, no secret: ids only).
func InsertOwnerRebind(ctx context.Context, db Execer, r RebindRow, now int64) error {
	if _, err := db.ExecContext(ctx, `INSERT INTO node_owner_rebinds(id,transfer_id,instance_id,device_id,from_uid,from_order,from_license,to_uid,to_order,to_license,
 revision,nonce,reason,issued_at,expires_at,state,updated) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, r.ID, r.TransferID, r.InstanceID, r.DeviceID,
		r.From.OwnerID, r.From.OrderID, r.From.LicenseID, r.To.OwnerID, r.To.OrderID, r.To.LicenseID, r.Revision, r.Nonce, r.Reason, r.IssuedAt, r.Expires, RebindPending, now); err != nil {
		return err
	}
	return Audit(ctx, db, "centre", "node.owner_rebind.sent:"+r.InstanceID+":"+r.ID, now)
}

// RowQuerier is *sql.DB, *sql.Tx or *sql.Conn.
type RowQuerier interface {
	Execer
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// OpenOwnerRebind reports an unfinished, unexpired rebind of iid (a
// missing table counts as none).
func OpenOwnerRebind(ctx context.Context, q RowQuerier, iid string, now int64) bool {
	var n int
	err := q.QueryRowContext(ctx, `SELECT count(*) FROM node_owner_rebinds WHERE instance_id=? AND state IN (?,?,?) AND expires_at>?`,
		iid, RebindPending, RebindAcked, RebindApplied, now).Scan(&n)
	return err == nil && n > 0
}

// ExpireOwnerRebinds moves every open rebind past its expiry to expired
// (audited node.owner_rebind.expired) and returns how many.
func ExpireOwnerRebinds(ctx context.Context, q RowQuerier, now int64) (int, error) {
	rows, err := q.QueryContext(ctx, `SELECT id,instance_id FROM node_owner_rebinds WHERE state IN (?,?,?) AND expires_at<=?`, RebindPending, RebindAcked, RebindApplied, now)
	if err != nil {
		if missingTable(err) {
			return 0, nil
		}
		return 0, err
	}
	var list [][2]string
	for rows.Next() {
		var id, iid string
		if rows.Scan(&id, &iid) == nil {
			list = append(list, [2]string{id, iid})
		}
	}
	rows.Close()
	n := 0
	for _, x := range list {
		res, err := q.ExecContext(ctx, `UPDATE node_owner_rebinds SET state=?,code='expired',updated=? WHERE id=? AND state IN (?,?,?)`,
			RebindExpired, now, x[0], RebindPending, RebindAcked, RebindApplied)
		if err != nil {
			return n, err
		}
		if k, _ := res.RowsAffected(); k == 1 {
			n++
			if err := Audit(ctx, q, "centre", "node.owner_rebind.expired:"+x[1]+":"+x[0], now); err != nil {
				return n, err
			}
		}
	}
	return n, nil
}

// RebindAlert is one failed or expired rebind (admin alert list).
type RebindAlert struct {
	ID, InstanceID, State, Code, FromUID, ToUID string
	At                                          int64
}

// OwnerRebindAlerts expires what is due, then lists the failed and
// expired rebinds of the last 30 days, newest first (at most 50).
func OwnerRebindAlerts(ctx context.Context, q RowQuerier, now int64) ([]RebindAlert, error) {
	if _, err := ExpireOwnerRebinds(ctx, q, now); err != nil {
		return nil, err
	}
	rows, err := q.QueryContext(ctx, `SELECT id,instance_id,state,code,from_uid,to_uid,updated FROM node_owner_rebinds WHERE state IN (?,?) AND updated>?
 ORDER BY updated DESC LIMIT 50`, RebindFailed, RebindExpired, now-30*86400)
	if err != nil {
		if missingTable(err) {
			return nil, nil
		}
		return nil, err
	}
	defer rows.Close()
	var out []RebindAlert
	for rows.Next() {
		var a RebindAlert
		if err := rows.Scan(&a.ID, &a.InstanceID, &a.State, &a.Code, &a.FromUID, &a.ToUID, &a.At); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// RebindAck is the agent's optional "owner_rebind_ack".
type RebindAck struct {
	RebindID, Status, Code string
}

var rebindCodeRe = regexp.MustCompile(`^[a-z0-9_]{1,40}$`)

// parseRebindAck validates the ack (ok=false: dropped).
func parseRebindAck(v any) (*RebindAck, bool) {
	m, ok := v.(map[string]any)
	if !ok || len(m) != 3 {
		return nil, false
	}
	id, ok1 := m["rebind_id"].(string)
	st, ok2 := m["status"].(string)
	code, ok3 := m["code"].(string)
	if !ok1 || !ok2 || !ok3 || !licensing.Identifier(id) || code != "" && !rebindCodeRe.MatchString(code) {
		return nil, false
	}
	switch st {
	case RebindEvAccepted, RebindEvApplied, RebindEvFailed:
	default:
		return nil, false
	}
	return &RebindAck{RebindID: id, Status: st, Code: code}, true
}

func loadOpenRebind(c ChannelConn, iid string) (*RebindRow, error) {
	rows, err := c.Query(`SELECT id,transfer_id,instance_id,device_id,from_uid,from_order,from_license,to_uid,to_order,to_license,revision,nonce,reason,
 issued_at,expires_at,state,code,done_rev FROM node_owner_rebinds WHERE instance_id=? AND state IN (?,?,?) ORDER BY issued_at DESC LIMIT 1`,
		iid, RebindPending, RebindAcked, RebindApplied)
	if err != nil {
		if missingTable(err) {
			return nil, nil
		}
		return nil, err
	}
	if len(rows) == 0 {
		return nil, nil
	}
	x := rows[0]
	return &RebindRow{ID: rowStr(x, "id"), TransferID: rowStr(x, "transfer_id"), InstanceID: rowStr(x, "instance_id"), DeviceID: rowStr(x, "device_id"),
		From:     licensing.Binding{OwnerID: rowStr(x, "from_uid"), OrderID: rowStr(x, "from_order"), LicenseID: rowStr(x, "from_license"), InstanceID: iid},
		To:       licensing.Binding{OwnerID: rowStr(x, "to_uid"), OrderID: rowStr(x, "to_order"), LicenseID: rowStr(x, "to_license"), InstanceID: iid},
		Revision: rowInt(x, "revision"), Nonce: rowStr(x, "nonce"), Reason: rowStr(x, "reason"), IssuedAt: rowInt(x, "issued_at"), Expires: rowInt(x, "expires_at"),
		State: rowStr(x, "state"), Code: rowStr(x, "code"), DoneRev: rowInt(x, "done_rev")}, nil
}

// rebindMove applies event to r (no-op when not allowed) and audits a
// state change. It returns the new state.
func rebindMove(c ChannelConn, r *RebindRow, event, code string, now int64) (string, error) {
	to, ok := RebindNext(r.State, event)
	if !ok {
		return r.State, nil
	}
	if to == r.State {
		return to, nil
	}
	set := `state=?,code=?,updated=?`
	args := []any{to, code, now}
	switch to {
	case RebindAcked:
		set += `,acked_at=?`
		args = append(args, now)
	case RebindApplied:
		set += `,applied_at=?`
		args = append(args, now)
	case RebindDone:
		set += `,done_at=?`
		args = append(args, now)
	}
	args = append(args, r.ID, r.State)
	n, err := c.Exec(`UPDATE node_owner_rebinds SET `+set+` WHERE id=? AND state=?`, args...)
	if err != nil || n != 1 {
		return r.State, err
	}
	if _, err := c.Exec(`INSERT INTO auth_audit(actor,action,at) VALUES(?,?,?)`, "instance:"+r.InstanceID, "node.owner_rebind."+to+":"+r.InstanceID+":"+r.ID, now); err != nil {
		return r.State, err
	}
	r.State, r.Code = to, code
	return to, nil
}

// ownerRebindStep runs before the config document is built: expiry,
// redeploy, the agent's ack and the applied-revision check. It returns
// the reply fields (nil = none).
func (s *Service) ownerRebindStep(c ChannelConn, req *Request, now int64) (map[string]any, error) {
	r, err := loadOpenRebind(c, req.InstanceID)
	if err != nil || r == nil {
		return nil, err
	}
	if now >= r.Expires {
		_, err := rebindMove(c, r, RebindEvExpired, "expired", now)
		return nil, err
	}
	// The registration moved to another device: the new owner deployed
	// the node again (nodeinstall reattach); the old path finished it.
	if req.AuthDevice != "" && req.AuthDevice != r.DeviceID {
		_, err := rebindMove(c, r, RebindEvRedeployed, "redeployed", now)
		return nil, err
	}
	if !hasCap(req.Caps, CapOwnerRebind) || req.AuthOwner != "" && req.AuthOwner != r.To.OwnerID {
		return nil, nil
	}
	out := map[string]any{}
	if a := req.RebindAck; a != nil && a.RebindID == r.ID {
		code := ""
		if a.Status == RebindEvFailed {
			code = a.Code
			if code == "" {
				code = "unknown"
			}
		}
		before := r.State
		if _, err := rebindMove(c, r, a.Status, code, now); err != nil {
			return nil, err
		}
		if before != RebindApplied && r.State == RebindApplied {
			// The node now runs as the new owner: one fresh document.
			if _, err := c.Exec(`UPDATE node_config SET rev=rev+1,updated=? WHERE instance_id=?`, now, req.InstanceID); err != nil {
				return nil, err
			}
			rows, err := c.Query(`SELECT rev FROM node_config WHERE instance_id=?`, req.InstanceID)
			if err != nil || len(rows) != 1 {
				return nil, err
			}
			r.DoneRev = rowInt(rows[0], "rev")
			if _, err := c.Exec(`UPDATE node_owner_rebinds SET done_rev=? WHERE id=?`, r.DoneRev, r.ID); err != nil {
				return nil, err
			}
		}
		out["owner_rebind_ack"] = map[string]any{"rebind_id": r.ID, "state": r.State}
	}
	if r.State == RebindApplied && r.DoneRev > 0 && req.AppliedRev >= r.DoneRev {
		if _, err := rebindMove(c, r, RebindEvConfigApplied, "", now); err != nil {
			return nil, err
		}
	}
	if (r.State == RebindPending || r.State == RebindAcked) && s.RebindSigner != nil {
		tok, err := s.RebindSigner(r.Rebind())
		if err != nil {
			return nil, err
		}
		out["owner_rebind"] = tok
		if _, err := c.Exec(`UPDATE node_owner_rebinds SET sent_at=? WHERE id=? AND sent_at=0`, now, r.ID); err != nil {
			return nil, err
		}
	}
	if len(out) == 0 {
		return nil, nil
	}
	return out, nil
}
