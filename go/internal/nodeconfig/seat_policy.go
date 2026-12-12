package nodeconfig

// seat_policy.go — automatic capacity (-15a): the admin-set per-node
// policy (node_policy), edited on the admin node page (nodes:write) and
// audited. Two parts:
//
//   - seat policy, sent in the config document only to nodes that
//     declared the cap "seat_policy" (1.0.15+), and only the keys an
//     administrator set explicitly:
//     "seat_policy":{"upstream_week_stop_pct":50..100,"no_h5_limit":true}
//     A node without a row (or with both parts at their default) gets no
//     key and keeps its own default (92 %, or its local
//     UPSTREAM_WEEK_STOP); an explicit centre value wins over the local one.
//   - the enterprise methods switch (methods_all, methods.go), which
//     changes the buyer sign-in assertion, never the config document.
//
// Hanoi (b11d4ebe…, Kris 11-23) is seeded once with 95 % and no 5-hour
// limit, the values of the interim map this table replaces. The seed is
// INSERT OR IGNORE and rows are never deleted (「恢复默认」 writes the
// defaults), so a later admin change is never undone by a restart.

import (
	"context"
	"database/sql"
	"errors"
	"strconv"
	"strings"
)

// CapSeatPolicy is the capability of a node (1.0.15+) that reads a
// seat_policy key in its config document: the upstream week stop line
// and whether the 5-hour window is ignored.
const CapSeatPolicy = "seat_policy"

// Seat policy bounds (the node agent accepts 50..100).
const (
	DefaultWeekStopPct = 92
	MinWeekStopPct     = 50
	MaxWeekStopPct     = 100
)

// HanoiInstance is the pilot node seeded with its interim policy.
const HanoiInstance = "b11d4ebe-ef24-48e0-8c3b-bff7a53ee174"

// NodePolicySchema is the per-node admin policy (week_stop_pct 0 = node
// default).
const NodePolicySchema = `CREATE TABLE IF NOT EXISTS node_policy(instance_id TEXT PRIMARY KEY,week_stop_pct INTEGER NOT NULL DEFAULT 0,no_h5_limit INTEGER NOT NULL DEFAULT 0,methods_all INTEGER NOT NULL DEFAULT 0,note TEXT NOT NULL DEFAULT '',actor TEXT NOT NULL,updated INTEGER NOT NULL)`

// seedNodePolicy keeps Hanoi's interim values after the migration.
func seedNodePolicy(db interface {
	Exec(string, ...any) (sql.Result, error)
}) error {
	_, err := db.Exec(`INSERT OR IGNORE INTO node_policy(instance_id,week_stop_pct,no_h5_limit,methods_all,note,actor,updated) VALUES(?,95,1,0,?,?,0)`,
		HanoiInstance, "Kris 11-23: stop at 95% of the upstream week, no 5h limit", "migration:-15a")
	return err
}

// NodePolicy is one node's admin policy (zero value = all defaults).
type NodePolicy struct {
	WeekStopPct int64 // 0 = node default (92)
	NoH5Limit   bool
	MethodsAll  bool
	Note, Actor string
	Updated     int64
}

// ErrPolicy is the refusal of an invalid policy change.
var ErrPolicy = errors.New("invalid_policy")

// NodePolicyOf reads instanceID's policy (zero value = none).
func (s *Service) NodePolicyOf(instanceID string) NodePolicy {
	var p NodePolicy
	var h5, all int64
	if s.DB.QueryRow(`SELECT week_stop_pct,no_h5_limit,methods_all,note,actor,updated FROM node_policy WHERE instance_id=?`, instanceID).
		Scan(&p.WeekStopPct, &h5, &all, &p.Note, &p.Actor, &p.Updated) != nil {
		return NodePolicy{}
	}
	p.NoH5Limit, p.MethodsAll = h5 != 0, all != 0
	return p
}

// SetNodePolicy stores instanceID's policy (week 0 = node default, else
// 50..100) with a required note and audits the change.
func (s *Service) SetNodePolicy(ctx context.Context, instanceID string, p NodePolicy, actor string) error {
	note := strings.TrimSpace(p.Note)
	if err := overrideArgs(instanceID, note, actor); err != nil {
		return err
	}
	if p.WeekStopPct != 0 && (p.WeekStopPct < MinWeekStopPct || p.WeekStopPct > MaxWeekStopPct) {
		return ErrPolicy
	}
	b := func(v bool) int64 {
		if v {
			return 1
		}
		return 0
	}
	now := s.now()
	return s.tx(func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO node_policy(instance_id,week_stop_pct,no_h5_limit,methods_all,note,actor,updated) VALUES(?,?,?,?,?,?,?)
 ON CONFLICT(instance_id) DO UPDATE SET week_stop_pct=excluded.week_stop_pct,no_h5_limit=excluded.no_h5_limit,methods_all=excluded.methods_all,note=excluded.note,actor=excluded.actor,updated=excluded.updated`,
			instanceID, p.WeekStopPct, b(p.NoH5Limit), b(p.MethodsAll), note, actor, now); err != nil {
			return err
		}
		return Audit(ctx, tx, actor, "node.policy:"+instanceID+":week="+strconv.FormatInt(p.WeekStopPct, 10)+
			":no_h5="+strconv.FormatInt(b(p.NoH5Limit), 10)+":methods_all="+strconv.FormatInt(b(p.MethodsAll), 10)+":"+note, now)
	})
}

// seatPolicyFor returns the seat_policy value for a node that declared
// CapSeatPolicy and has explicit admin values, or nil (key left out).
func seatPolicyFor(c ChannelConn, req *Request) (map[string]any, error) {
	if req == nil || !hasCap(req.Caps, CapSeatPolicy) {
		return nil, nil
	}
	rows, err := c.Query(`SELECT week_stop_pct,no_h5_limit FROM node_policy WHERE instance_id=?`, req.InstanceID)
	if err != nil {
		if missingTable(err) {
			return nil, nil
		}
		return nil, err
	}
	if len(rows) != 1 {
		return nil, nil
	}
	out := map[string]any{}
	if w := rowInt(rows[0], "week_stop_pct"); w >= MinWeekStopPct && w <= MaxWeekStopPct {
		out["upstream_week_stop_pct"] = w
	}
	if rowInt(rows[0], "no_h5_limit") != 0 {
		out["no_h5_limit"] = true
	}
	if len(out) == 0 {
		return nil, nil
	}
	return out, nil
}
