package nodeconfig

// bindask.go — binds that do not come from the account's own install code
// (-15c1 review, Kris: no manual step on the node card). A node bound to an
// account but installed with no code or with a code another account issued
// is not confirmed automatically; instead the bound owner gets one e-mail
// with signed, single-use 「是我的 / 不是我的」 links (portal
// node_bind_ask.go). 「是我的」 records the approval and the node's next
// check-in confirms it through the normal approve step (hubroutes
// autoConfirm -> licensing ConfirmFor); 「不是我的」 removes the node from
// the account like 「删除节点」. One row per node and owner, so one mail.

import (
	"context"
	"database/sql"
	"errors"
)

// BindAskSchema is the ask log (one row per node and owner).
var BindAskSchema = []string{
	`CREATE TABLE IF NOT EXISTS node_bind_ask(request_id TEXT PRIMARY KEY,owner_id TEXT NOT NULL,instance_id TEXT NOT NULL,created INTEGER NOT NULL,answer TEXT NOT NULL DEFAULT '',answered_at INTEGER NOT NULL DEFAULT 0)`,
	`CREATE UNIQUE INDEX IF NOT EXISTS node_bind_ask_node ON node_bind_ask(instance_id,owner_id)`,
	`CREATE INDEX IF NOT EXISTS node_bind_ask_created ON node_bind_ask(created)`,
}

// Bind-ask answers.
const (
	BindAskMine = "mine"
	BindAskNot  = "not"
)

// Bind-ask refusals.
var (
	ErrBindAskUnknown  = errors.New("bind_ask_unknown")
	ErrBindAskExpired  = errors.New("bind_ask_expired")
	ErrBindAskAnswered = errors.New("bind_ask_answered")
	ErrBindAskAnswer   = errors.New("bind_ask_answer")
)

// BindAsk is one asked bind.
type BindAsk struct {
	RequestID, Owner, InstanceID, Answer string
	Created                              int64
}

// BoundOwner is the account instanceID is bound to ("" = none).
func (s *Service) BoundOwner(instanceID string) string {
	var owner string
	if !instanceRe.MatchString(instanceID) || s.DB.QueryRow(`SELECT owner_id FROM license_authority_bindings WHERE instance_id=?`, instanceID).Scan(&owner) != nil {
		return ""
	}
	return owner
}

// RecordBindAsk logs that owner is asked about instanceID (its bind request
// requestID); a node already asked of that owner keeps its first row. It
// reports whether a new ask (and so a mail) was recorded.
func (s *Service) RecordBindAsk(ctx context.Context, owner, instanceID, requestID string) (bool, error) {
	if owner == "" || !instanceRe.MatchString(instanceID) || requestID == "" {
		return false, ErrBindAskUnknown
	}
	now := s.now()
	added := false
	err := s.tx(func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `INSERT INTO node_bind_ask(request_id,owner_id,instance_id,created) VALUES(?,?,?,?) ON CONFLICT DO NOTHING`,
			requestID, owner, instanceID, now)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return nil
		}
		added = true
		return Audit(ctx, tx, "bindask:"+owner, "node.bind_asked:"+instanceID+":request="+requestID, now)
	})
	return added, err
}

// BindAskEntry is the ask requestID.
func (s *Service) BindAskEntry(requestID string) (BindAsk, bool) {
	a := BindAsk{RequestID: requestID}
	if requestID == "" || s.DB.QueryRow(`SELECT owner_id,instance_id,created,answer FROM node_bind_ask WHERE request_id=?`, requestID).
		Scan(&a.Owner, &a.InstanceID, &a.Created, &a.Answer) != nil {
		return a, false
	}
	return a, true
}

// BindAsksSince lists the asks logged after since (at most limit, oldest
// first); a missing table is none.
func BindAsksSince(ctx context.Context, q interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}, since int64, limit int) ([]BindAsk, error) {
	rows, err := q.QueryContext(ctx, `SELECT request_id,owner_id,instance_id,created,answer FROM node_bind_ask WHERE created>? ORDER BY created,request_id LIMIT ?`, since, limit)
	if err != nil {
		if missingTable(err) {
			return nil, nil
		}
		return nil, err
	}
	defer rows.Close()
	var out []BindAsk
	for rows.Next() {
		var a BindAsk
		if err := rows.Scan(&a.RequestID, &a.Owner, &a.InstanceID, &a.Created, &a.Answer); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// AnswerBindAsk spends one of the ask's links (the caller has checked its
// signature): within UnbindWindow of the ask, once. 「是我的」 records the
// approval (the node's next check-in confirms it); 「不是我的」 removes the
// node from the account (RemoveNode). Both are audited.
func (s *Service) AnswerBindAsk(ctx context.Context, requestID, answer string) (BindAsk, error) {
	if answer != BindAskMine && answer != BindAskNot {
		return BindAsk{}, ErrBindAskAnswer
	}
	a, ok := s.BindAskEntry(requestID)
	if !ok {
		return a, ErrBindAskUnknown
	}
	now := s.now()
	if now-a.Created > UnbindWindow {
		return a, ErrBindAskExpired
	}
	err := s.tx(func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE node_bind_ask SET answer=?,answered_at=? WHERE request_id=? AND answer=''`, answer, now, requestID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrBindAskAnswered
		}
		return Audit(ctx, tx, a.Owner, "node.bind_ask_"+answer+":"+a.InstanceID+":request="+requestID, now)
	})
	if err != nil {
		return a, err
	}
	a.Answer = answer
	if answer == BindAskNot {
		if err := s.RemoveNode(a.Owner, a.InstanceID); err != nil && !errors.Is(err, ErrRemoveNotOwner) {
			// Not removed: give the link back so the owner can try again.
			_, _ = s.DB.ExecContext(ctx, `UPDATE node_bind_ask SET answer='',answered_at=0 WHERE request_id=?`, requestID)
			return a, err
		}
	}
	return a, nil
}

// BindApproved reports whether the account instanceID is bound to answered
// 「是我的」 for it.
func (s *Service) BindApproved(instanceID string) (string, bool) {
	owner := s.BoundOwner(instanceID)
	if owner == "" {
		return "", false
	}
	var n int
	if s.DB.QueryRow(`SELECT count(*) FROM node_bind_ask WHERE instance_id=? AND owner_id=? AND answer=?`, instanceID, owner, BindAskMine).Scan(&n) != nil || n == 0 {
		return "", false
	}
	return owner, true
}

func init() { Schema = append(Schema, BindAskSchema...) }
