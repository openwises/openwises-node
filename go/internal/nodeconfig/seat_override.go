package nodeconfig

// seat_override.go — the supported admin path for a per-node Claude seat
// limit (-14b): node_claude_limit_override (-14a) is written only here,
// validated and audited in the same transaction, from the admin node
// page (「席位上限（覆盖）」) and the nodeadmin.seat_override channel op.

import (
	"context"
	"database/sql"
	"errors"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Seat override bounds.
const (
	MinClaudeLimitOverride = 1
	MaxClaudeLimitOverride = 400
	MaxOverrideNoteRunes   = 300
)

// Seat override refusals.
var (
	ErrOverrideLimit = errors.New("invalid_seat_limit")
	ErrOverrideNote  = errors.New("note_required")
	ErrOverrideNode  = errors.New("invalid_instance")
	ErrOverrideActor = errors.New("invalid_actor")
)

// ClaudeLimitOverride is a node's override row (Limit 0 = none).
type ClaudeLimitOverride struct {
	Limit   int64
	Note    string
	Actor   string
	Created int64
}

func validOverrideText(s string, max int) bool {
	return utf8.ValidString(s) && utf8.RuneCountInString(s) <= max && !strings.ContainsAny(s, "\x00\r\n")
}

// ClaudeLimitOverrideOf reads instanceID's override (zero value = none).
func (s *Service) ClaudeLimitOverrideOf(instanceID string) ClaudeLimitOverride {
	var o ClaudeLimitOverride
	_ = s.DB.QueryRow(`SELECT seat_limit,note,actor,created FROM node_claude_limit_override WHERE instance_id=?`, instanceID).Scan(&o.Limit, &o.Note, &o.Actor, &o.Created)
	return o
}

// ReportedClaudeLimit is the limit from the node's Claude accounts alone
// (what applies once the override is cleared).
func (s *Service) ReportedClaudeLimit(instanceID string) int64 {
	return latestSeatReport(context.Background(), s.DB, instanceID).ClaudeLimit()
}

func overrideArgs(instanceID, note, actor string) error {
	if !instanceRe.MatchString(instanceID) {
		return ErrOverrideNode
	}
	if actor == "" || !validOverrideText(actor, 200) {
		return ErrOverrideActor
	}
	if strings.TrimSpace(note) == "" || !validOverrideText(note, MaxOverrideNoteRunes) {
		return ErrOverrideNote
	}
	return nil
}

// SetClaudeLimitOverride sets instanceID's Claude seat limit to limit
// (1..400) with a required note, and audits it.
func (s *Service) SetClaudeLimitOverride(ctx context.Context, instanceID string, limit int64, note, actor string) error {
	if limit < MinClaudeLimitOverride || limit > MaxClaudeLimitOverride {
		return ErrOverrideLimit
	}
	note = strings.TrimSpace(note)
	if err := overrideArgs(instanceID, note, actor); err != nil {
		return err
	}
	now := s.now()
	return s.tx(func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO node_claude_limit_override(instance_id,seat_limit,note,actor,created) VALUES(?,?,?,?,?)
 ON CONFLICT(instance_id) DO UPDATE SET seat_limit=excluded.seat_limit,note=excluded.note,actor=excluded.actor,created=excluded.created`,
			instanceID, limit, note, actor, now); err != nil {
			return err
		}
		return Audit(ctx, tx, actor, "node.seat_override:"+instanceID+":"+strconv.FormatInt(limit, 10)+":"+note, now)
	})
}

// ClearClaudeLimitOverride removes instanceID's override (the node's
// reported Claude accounts apply again) with a required note, and audits
// it; it reports whether an override was there.
func (s *Service) ClearClaudeLimitOverride(ctx context.Context, instanceID, note, actor string) (bool, error) {
	note = strings.TrimSpace(note)
	if err := overrideArgs(instanceID, note, actor); err != nil {
		return false, err
	}
	now := s.now()
	removed := false
	err := s.tx(func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `DELETE FROM node_claude_limit_override WHERE instance_id=?`, instanceID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return nil
		}
		removed = true
		return Audit(ctx, tx, actor, "node.seat_override_cleared:"+instanceID+":"+note, now)
	})
	return removed, err
}
