// Package bans is the account ban record (-14b, Kris 2026-11-22): one row
// per banned account in account_bans, the neutral API guard every sharer
// write path calls (SharerRestricted), the public-listing filter
// (HiddenOwners), the forum restriction claim (Restriction) and a small
// audit helper. It depends on database/sql only, so payouts, nodeconfig,
// nodeinstall, seatcheckout and directory can all call it; the steps
// that change other packages' state (seat revokes, node removal, payout
// freeze, forum mute) are orchestrated in portal (bans_*.go).
//
// States (kind sharer): provisional 「待审核暂停」 → wind_down
// 「违规分享者：先禁言」 → permanent, or → lifted 「误判」 from provisional
// or wind_down. Kind buyer goes straight to permanent. A row never becomes
// permanent on its own from provisional.
package bans

import (
	"context"
	"database/sql"
	"errors"
	"strings"
)

// Kinds.
const (
	KindBuyer  = "buyer"
	KindSharer = "sharer"
)

// States.
const (
	StateProvisional = "provisional"
	StateWindDown    = "wind_down"
	StatePermanent   = "permanent"
	StateLifted      = "lifted"
)

// Sources.
const (
	SourceAdmin  = "admin"
	SourceForum  = "forum"
	SourceFilter = "filter"
)

// Schema is the additive DDL (applied with the portal core tables).
var Schema = []string{
	`CREATE TABLE IF NOT EXISTS account_bans(uid TEXT PRIMARY KEY,kind TEXT NOT NULL,state TEXT NOT NULL,reason_code TEXT NOT NULL DEFAULT '',
    evidence_ref TEXT NOT NULL DEFAULT '',source TEXT NOT NULL,actor TEXT NOT NULL,created INTEGER NOT NULL,end_at INTEGER NOT NULL DEFAULT 0,
    permanent_at INTEGER NOT NULL DEFAULT 0,lifted_at INTEGER NOT NULL DEFAULT 0,lifted_by TEXT NOT NULL DEFAULT '',note TEXT NOT NULL DEFAULT '',
    updated INTEGER NOT NULL DEFAULT 0,alert_at INTEGER NOT NULL DEFAULT 0,escalated_at INTEGER NOT NULL DEFAULT 0,
    forum_restriction TEXT NOT NULL DEFAULT 'none',forum_pushed TEXT NOT NULL DEFAULT 'none',forum_event INTEGER NOT NULL DEFAULT 0,
    shortfall_minor INTEGER NOT NULL DEFAULT 0,shortfall_currency TEXT NOT NULL DEFAULT '')`,
	`CREATE INDEX IF NOT EXISTS account_bans_state ON account_bans(state,kind)`,
	// Small key/value state of the ban worker (forum cursor, last pass).
	`CREATE TABLE IF NOT EXISTS ban_state(name TEXT PRIMARY KEY,value TEXT NOT NULL,updated INTEGER NOT NULL)`,
	// Forum-only holds of provisional zero-tolerance events (forumhold.go).
	HoldSchema,
}

// Ban is one account_bans row.
type Ban struct {
	UID, Kind, State, ReasonCode, EvidenceRef, Source, Actor string
	Created, EndAt, PermanentAt, LiftedAt                    int64
	LiftedBy, Note                                           string
	AlertAt, EscalatedAt                                     int64
	ForumRestriction                                         string
	ForumEvent                                               int64
	ShortfallMinor                                           int64
	ShortfallCurrency                                        string
}

// Active reports whether the ban still restricts the account.
func (b *Ban) Active() bool { return b != nil && b.State != StateLifted }

// Restricts reports whether the ban blocks sharer writes (every active
// state, buyer bans included: the account is disabled anyway).
func (b *Ban) Restricts() bool { return b.Active() }

// Error is a refusal with bilingual text.
type Error struct{ Code, Zh, En string }

func (e *Error) Error() string { return "bans: " + e.Code }

// Text is the message in lang ("en" or anything else = zh).
func (e *Error) Text(lang string) string {
	if lang == "en" {
		return e.En
	}
	return e.Zh
}

var (
	// ErrRestricted is the neutral refusal of every guarded write: it
	// never says why (the account's own status notice does).
	ErrRestricted = &Error{"account_restricted", "暂时无法完成，请联系客服。", "This can't be completed right now. Please contact support."}
	// ErrReview is a sign-up / onboarding attempt held for review.
	ErrReview = &Error{"under_review", "正在审核，审核完成后会邮件通知你。", "Under review. We will e-mail you when it is done."}
	// ErrState: the transition is not allowed from the current state.
	ErrState = &Error{"ban_state", "当前状态下不能执行这个操作。", "This action is not available in the current state."}
	// ErrInput: missing reason, evidence or unknown account.
	ErrInput = &Error{"ban_input", "请填写原因和证据编号。", "Enter a reason and an evidence reference."}
)

// Querier is *sql.DB, *sql.Conn or *sql.Tx.
type Querier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

// Execer is a Querier that writes.
type Execer interface {
	Querier
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

// MissingTable reports a "no such table" / "does not exist" error.
func MissingTable(err error) bool {
	if err == nil {
		return false
	}
	m := strings.ToLower(err.Error())
	return strings.Contains(m, "no such table") || strings.Contains(m, "does not exist")
}

const banCols = `uid,kind,state,reason_code,evidence_ref,source,actor,created,end_at,permanent_at,lifted_at,lifted_by,note,alert_at,escalated_at,forum_restriction,forum_event,shortfall_minor,shortfall_currency`

func scan(sc interface{ Scan(...any) error }) (*Ban, error) {
	b := &Ban{}
	err := sc.Scan(&b.UID, &b.Kind, &b.State, &b.ReasonCode, &b.EvidenceRef, &b.Source, &b.Actor, &b.Created, &b.EndAt, &b.PermanentAt,
		&b.LiftedAt, &b.LiftedBy, &b.Note, &b.AlertAt, &b.EscalatedAt, &b.ForumRestriction, &b.ForumEvent, &b.ShortfallMinor, &b.ShortfallCurrency)
	return b, err
}

// Get returns uid's ban row (nil = none; a missing table is none).
func Get(ctx context.Context, q Querier, uid string) (*Ban, error) {
	if uid == "" {
		return nil, nil
	}
	b, err := scan(q.QueryRowContext(ctx, `SELECT `+banCols+` FROM account_bans WHERE uid=?`, uid))
	if errors.Is(err, sql.ErrNoRows) || MissingTable(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return b, nil
}

// List returns the rows in one of states (newest first, at most limit).
func List(ctx context.Context, q Querier, limit int, states ...string) ([]Ban, error) {
	if len(states) == 0 || limit < 1 {
		return nil, nil
	}
	args := make([]any, 0, len(states)+1)
	ph := make([]string, 0, len(states))
	for _, s := range states {
		args = append(args, s)
		ph = append(ph, "?")
	}
	args = append(args, limit)
	rows, err := q.QueryContext(ctx, `SELECT `+banCols+` FROM account_bans WHERE state IN (`+strings.Join(ph, ",")+`) ORDER BY created DESC LIMIT ?`, args...)
	if MissingTable(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Ban
	for rows.Next() {
		b, err := scan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *b)
	}
	return out, rows.Err()
}

// SharerRestricted is the one API-level guard (-14b): nil when uid may
// change its sharer side (plans, sales, nodes, payout method, listing),
// ErrRestricted (neutral) while any ban of the account is active. Taking
// things off sale is never guarded by callers. A store without the table
// (old tests, other planes) is unrestricted; a read error refuses.
func SharerRestricted(ctx context.Context, q Querier, uid string) error {
	if uid == "" {
		return nil
	}
	var state string
	err := q.QueryRowContext(ctx, `SELECT state FROM account_bans WHERE uid=?`, uid).Scan(&state)
	if errors.Is(err, sql.ErrNoRows) || MissingTable(err) {
		return nil
	}
	if err != nil {
		return ErrRestricted
	}
	if state == StateLifted {
		return nil
	}
	return ErrRestricted
}

// Restricted is SharerRestricted as a bool (for listings and badges).
func Restricted(ctx context.Context, q Querier, uid string) bool {
	return SharerRestricted(ctx, q, uid) != nil
}

// HiddenOwners are the accounts whose nodes leave the public listing
// (/network, home.json, node pages): sharers in provisional, wind_down or
// permanent — the one exception to "full nodes still show", violators only.
func HiddenOwners(ctx context.Context, q Querier) map[string]bool {
	out := map[string]bool{}
	rows, err := q.QueryContext(ctx, `SELECT uid FROM account_bans WHERE state IN ('provisional','wind_down','permanent')`)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var uid string
		if rows.Scan(&uid) == nil {
			out[uid] = true
		}
	}
	return out
}

// Restriction is the forum SSO "restricted" claim: "banned" for a
// permanent ban, "muted" during wind_down or while a forum hold is active,
// else "none" (the same value the ban worker pushes, so a sign-in never
// lifts a pushed hold).
func Restriction(ctx context.Context, q Querier, uid string) string {
	b, err := Get(ctx, q, uid)
	if err == nil && b != nil {
		switch b.State {
		case StatePermanent:
			return "banned"
		case StateWindDown:
			return "muted"
		}
	}
	if HoldMuted(ctx, q, uid) {
		return "muted"
	}
	return "none"
}

// Audit writes one auth_audit row (actor, action, at). The ban actions
// are "ban.<step>:<uid>[:detail]".
func Audit(ctx context.Context, c Execer, actor, action string, at int64) error {
	_, err := c.ExecContext(ctx, `INSERT INTO auth_audit(actor,action,at) VALUES(?,?,?)`, actor, action, at)
	return err
}

// GetState / SetState read and write ban_state (worker cursor etc.).
func GetState(ctx context.Context, q Querier, name string) string {
	var v string
	if q.QueryRowContext(ctx, `SELECT value FROM ban_state WHERE name=?`, name).Scan(&v) != nil {
		return ""
	}
	return v
}

// SetState stores name=value.
func SetState(ctx context.Context, c Execer, name, value string, now int64) error {
	_, err := c.ExecContext(ctx, `INSERT INTO ban_state(name,value,updated) VALUES(?,?,?) ON CONFLICT(name) DO UPDATE SET value=excluded.value,updated=excluded.updated`, name, value, now)
	return err
}

// Upsert writes b (insert or replace every field but created when the
// row exists). Callers check transitions first.
func Upsert(ctx context.Context, c Execer, b *Ban, now int64) error {
	_, err := c.ExecContext(ctx, `INSERT INTO account_bans(`+banCols+`,updated) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
ON CONFLICT(uid) DO UPDATE SET kind=excluded.kind,state=excluded.state,reason_code=excluded.reason_code,evidence_ref=excluded.evidence_ref,
source=excluded.source,actor=excluded.actor,created=excluded.created,end_at=excluded.end_at,permanent_at=excluded.permanent_at,lifted_at=excluded.lifted_at,
lifted_by=excluded.lifted_by,note=excluded.note,alert_at=excluded.alert_at,escalated_at=excluded.escalated_at,forum_restriction=excluded.forum_restriction,
forum_event=excluded.forum_event,shortfall_minor=excluded.shortfall_minor,shortfall_currency=excluded.shortfall_currency,updated=excluded.updated`,
		b.UID, b.Kind, b.State, b.ReasonCode, b.EvidenceRef, b.Source, b.Actor, b.Created, b.EndAt, b.PermanentAt, b.LiftedAt, b.LiftedBy, b.Note,
		b.AlertAt, b.EscalatedAt, b.ForumRestriction, b.ForumEvent, b.ShortfallMinor, b.ShortfallCurrency, now)
	return err
}

// ValidReason bounds a free-text reason / note (1–300 runes, no NUL/CR/LF).
func ValidReason(s string) bool {
	s = strings.TrimSpace(s)
	return s != "" && len([]rune(s)) <= 300 && !strings.ContainsAny(s, "\x00\r\n")
}

// ValidEvidence accepts refs such as forum:topic/12#r3, filter:7, ticket:9
// (the forum's evidence charset, 3–120 bytes).
func ValidEvidence(s string) bool {
	if len(s) < 3 || len(s) > 120 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte(":/#_-.", c) >= 0) {
			return false
		}
	}
	return true
}
