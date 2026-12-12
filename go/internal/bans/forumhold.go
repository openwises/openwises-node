package bans

import (
	"context"
	"database/sql"
	"errors"
)

// Forum holds (coordinator 2026-11-27, zero tolerance). A provisional
// zero-tolerance event from the forum (a filter hit, not yet confirmed by
// a forum administrator) only suspends forum posting for that member,
// buyer or sharer: the centre pushes members.set_restriction muted and
// does nothing else to the account. The permanent account ban runs only on
// an administrator-confirmed event. A retraction lifts the hold still
// resting on the event it names (matched by forum event id).
//
// One row per account; restriction is what the forum should have, pushed
// what was last pushed (the ban worker pushes while they differ).

// Hold states.
const (
	HoldActive = "active" // forum posting suspended (restriction muted)
	HoldLifted = "lifted" // retracted: restriction none until pushed
	HoldClosed = "closed" // superseded by an account ban, which now drives the forum
)

// HoldSchema is the additive DDL of forum_holds (part of Schema).
const HoldSchema = `CREATE TABLE IF NOT EXISTS forum_holds(uid TEXT PRIMARY KEY,event INTEGER NOT NULL,category TEXT NOT NULL DEFAULT '',
    evidence_ref TEXT NOT NULL DEFAULT '',state TEXT NOT NULL,restriction TEXT NOT NULL DEFAULT 'none',pushed TEXT NOT NULL DEFAULT 'none',
    created INTEGER NOT NULL,updated INTEGER NOT NULL)`

// Hold is one forum_holds row.
type Hold struct {
	UID                          string
	Event                        int64
	Category, EvidenceRef, State string
	Restriction, Pushed          string
	Created, Updated             int64
}

// GetHold returns uid's hold (nil = none; a missing table is none).
func GetHold(ctx context.Context, q Querier, uid string) (*Hold, error) {
	if uid == "" {
		return nil, nil
	}
	h := &Hold{}
	err := q.QueryRowContext(ctx, `SELECT uid,event,category,evidence_ref,state,restriction,pushed,created,updated FROM forum_holds WHERE uid=?`, uid).
		Scan(&h.UID, &h.Event, &h.Category, &h.EvidenceRef, &h.State, &h.Restriction, &h.Pushed, &h.Created, &h.Updated)
	if errors.Is(err, sql.ErrNoRows) || MissingTable(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return h, nil
}

// PutHold writes h (insert or replace every field but created).
func PutHold(ctx context.Context, c Execer, h *Hold, now int64) error {
	_, err := c.ExecContext(ctx, `INSERT INTO forum_holds(uid,event,category,evidence_ref,state,restriction,pushed,created,updated) VALUES(?,?,?,?,?,?,?,?,?)
ON CONFLICT(uid) DO UPDATE SET event=excluded.event,category=excluded.category,evidence_ref=excluded.evidence_ref,state=excluded.state,
restriction=excluded.restriction,pushed=excluded.pushed,updated=excluded.updated`,
		h.UID, h.Event, h.Category, h.EvidenceRef, h.State, h.Restriction, h.Pushed, now, now)
	return err
}

// HoldMuted reports an active hold (forum posting suspended).
func HoldMuted(ctx context.Context, q Querier, uid string) bool {
	h, err := GetHold(ctx, q, uid)
	return err == nil && h != nil && h.State == HoldActive
}
