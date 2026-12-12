package nodeconfig

// autoconfirm.go — automatic bind of a node installed with the account's
// own install code. -14b had a timed switch (「接下来 N 小时内，自动确认我
// 账号下的新节点安装」); -15c1 (Kris: as little human involvement as
// possible) makes it always on for the account's own codes: a node that
// asks for its bind confirmation and was installed with a single-use
// install code minted by the bound account itself (node_install_codes.
// owner_id; codes expire 1 h after minting and are used once), used
// within AutoConfirmCodeWindow, is confirmed centre-side through the same
// approve step as the owner's 「确认绑定」 (hubroutes autoConfirm ->
// licensing ConfirmFor). There is no switch and no confirm click any more;
// the owner_autoconfirm table and SetAutoConfirm / ClearAutoConfirm stay
// (old rows are harmless) but nothing reads them. Every automatic
// confirmation is audited and logged in node_autoconfirm_log, which the
// account mail pass turns into one 「节点已自动确认」 e-mail with a
// one-click 「这不是我的机器」 unbind link (portal node_unbind.go: signed
// token, 7 days, single use, audited — UseUnbind below).

import (
	"context"
	"database/sql"
	"errors"
	"strconv"
)

// AutoConfirmSchema holds the per-owner switch and the confirmation log.
var AutoConfirmSchema = []string{
	`CREATE TABLE IF NOT EXISTS owner_autoconfirm(owner_id TEXT PRIMARY KEY,until INTEGER NOT NULL,created INTEGER NOT NULL,actor TEXT NOT NULL)`,
	`CREATE TABLE IF NOT EXISTS node_autoconfirm_log(request_id TEXT PRIMARY KEY,owner_id TEXT NOT NULL,instance_id TEXT NOT NULL,created INTEGER NOT NULL)`,
	`CREATE INDEX IF NOT EXISTS node_autoconfirm_log_created ON node_autoconfirm_log(created)`,
	`CREATE TABLE IF NOT EXISTS node_unbind_used(request_id TEXT PRIMARY KEY,used_at INTEGER NOT NULL)`,
}

// AutoConfirmHours are the durations the owner can pick.
var AutoConfirmHours = []int64{1, 6, 24}

// AutoConfirmCodeWindow is how long after its install code was used a
// node can still be confirmed automatically (the agent asks right after
// the code exchange and again every few minutes): 1 h, the life of an
// install code.
const AutoConfirmCodeWindow = 3600

// UnbindWindow is how long the 「这不是我的机器」 link in the mail works.
const UnbindWindow = 7 * 86400

// ErrAutoConfirmHours is a duration other than 1, 6 or 24 hours.
var ErrAutoConfirmHours = errors.New("invalid_hours")

func validAutoConfirmHours(h int64) bool {
	for _, v := range AutoConfirmHours {
		if v == h {
			return true
		}
	}
	return false
}

// SetAutoConfirm turns the switch on for owner for hours (1, 6 or 24)
// from now; actor is who did it (the owner's own uid). It returns the
// end time.
func (s *Service) SetAutoConfirm(ctx context.Context, owner string, hours int64, actor string) (int64, error) {
	if !validAutoConfirmHours(hours) {
		return 0, ErrAutoConfirmHours
	}
	if owner == "" || actor == "" || !validOverrideText(owner, 200) || !validOverrideText(actor, 200) {
		return 0, ErrOverrideActor
	}
	now := s.now()
	until := now + hours*3600
	return until, s.tx(func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO owner_autoconfirm(owner_id,until,created,actor) VALUES(?,?,?,?)
 ON CONFLICT(owner_id) DO UPDATE SET until=excluded.until,created=excluded.created,actor=excluded.actor`, owner, until, now, actor); err != nil {
			return err
		}
		return Audit(ctx, tx, actor, "node.autoconfirm_on:"+owner+":"+strconv.FormatInt(hours, 10)+"h:until="+strconv.FormatInt(until, 10), now)
	})
}

// ClearAutoConfirm turns the switch off now (「立即关闭」); it reports
// whether it was on.
func (s *Service) ClearAutoConfirm(ctx context.Context, owner, actor string) (bool, error) {
	if owner == "" || actor == "" {
		return false, ErrOverrideActor
	}
	now := s.now()
	was := false
	err := s.tx(func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `DELETE FROM owner_autoconfirm WHERE owner_id=?`, owner)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return nil
		}
		was = true
		return Audit(ctx, tx, actor, "node.autoconfirm_off:"+owner, now)
	})
	return was, err
}

// AutoConfirmUntil is when owner's switch ends (0 = off or expired).
func (s *Service) AutoConfirmUntil(owner string) int64 {
	var until int64
	if err := s.DB.QueryRow(`SELECT until FROM owner_autoconfirm WHERE owner_id=?`, owner).Scan(&until); err != nil || until <= s.now() {
		return 0
	}
	return until
}

// AutoConfirmOwner decides whether a node asking for its bind
// confirmation is confirmed automatically, and for which account: the
// single-use install code the node was installed with (one code, one
// machine: node_install_codes.instance_id) was minted by the account the
// node is bound to. A node that never finished its first bind confirms on
// any later check-in, so binds left pending from before -15c1 confirm on
// their next pass; a node that was registered before (a re-bind) only
// within AutoConfirmCodeWindow of the code's use. Anything else (no code,
// another account's code) is no; those binds are asked by e-mail
// (bindask.go).
func (s *Service) AutoConfirmOwner(instanceID string) (string, bool) {
	if !instanceRe.MatchString(instanceID) {
		return "", false
	}
	now := s.now()
	var codeOwner string
	var usedAt int64
	if err := s.DB.QueryRow(`SELECT owner_id,used_at FROM node_install_codes WHERE instance_id=? AND used_at IS NOT NULL ORDER BY used_at DESC LIMIT 1`,
		instanceID).Scan(&codeOwner, &usedAt); err != nil || codeOwner == "" {
		return "", false
	}
	if usedAt <= now-AutoConfirmCodeWindow && s.registeredBefore(instanceID) {
		return "", false
	}
	var bound string
	if err := s.DB.QueryRow(`SELECT owner_id FROM license_authority_bindings WHERE instance_id=?`, instanceID).Scan(&bound); err != nil || bound != codeOwner {
		return "", false
	}
	return codeOwner, true
}

// registeredBefore reports whether instanceID finished a bind before (an
// instance_registrations row; a missing table is no).
func (s *Service) registeredBefore(instanceID string) bool {
	var n int
	if err := s.DB.QueryRow(`SELECT count(*) FROM instance_registrations WHERE instance_id=?`, instanceID).Scan(&n); err != nil {
		return !missingTable(err)
	}
	return n > 0
}

// RecordAutoConfirmed audits one automatic confirmation and logs it for
// the owner's e-mail.
func (s *Service) RecordAutoConfirmed(ctx context.Context, owner, instanceID, requestID string) error {
	now := s.now()
	return s.tx(func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `INSERT INTO node_autoconfirm_log(request_id,owner_id,instance_id,created) VALUES(?,?,?,?) ON CONFLICT(request_id) DO NOTHING`,
			requestID, owner, instanceID, now)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return nil // already recorded
		}
		return Audit(ctx, tx, "autoconfirm:"+owner, "node.autoconfirmed:"+instanceID+":request="+requestID, now)
	})
}

// AutoConfirmed is one logged automatic confirmation.
type AutoConfirmed struct {
	RequestID, Owner, InstanceID string
	Created                      int64
}

// AutoConfirmedSince lists the confirmations logged after since (at most
// limit, oldest first); a missing table is none.
func AutoConfirmedSince(ctx context.Context, q interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}, since int64, limit int) ([]AutoConfirmed, error) {
	rows, err := q.QueryContext(ctx, `SELECT request_id,owner_id,instance_id,created FROM node_autoconfirm_log WHERE created>? ORDER BY created,request_id LIMIT ?`, since, limit)
	if err != nil {
		if missingTable(err) {
			return nil, nil
		}
		return nil, err
	}
	defer rows.Close()
	var out []AutoConfirmed
	for rows.Next() {
		var a AutoConfirmed
		if err := rows.Scan(&a.RequestID, &a.Owner, &a.InstanceID, &a.Created); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// AutoConfirmedEntry is the logged confirmation requestID.
func (s *Service) AutoConfirmedEntry(requestID string) (AutoConfirmed, bool) {
	a := AutoConfirmed{RequestID: requestID}
	if requestID == "" || s.DB.QueryRow(`SELECT owner_id,instance_id,created FROM node_autoconfirm_log WHERE request_id=?`, requestID).Scan(&a.Owner, &a.InstanceID, &a.Created) != nil {
		return a, false
	}
	return a, true
}

// Unbind refusals.
var (
	ErrUnbindExpired = errors.New("unbind_expired")
	ErrUnbindUsed    = errors.New("unbind_used")
	ErrUnbindUnknown = errors.New("unbind_unknown")
)

// UseUnbind spends the 「这不是我的机器」 link of the automatic
// confirmation requestID (the caller has checked its signature): within
// UnbindWindow of the confirmation, once. It removes the node from the
// account (RemoveNode: license and device revoked) and audits
// node.unbind_by_mail; a node the account no longer holds is only marked
// used. It returns the confirmation.
func (s *Service) UseUnbind(ctx context.Context, requestID string) (AutoConfirmed, error) {
	a, ok := s.AutoConfirmedEntry(requestID)
	if !ok {
		return a, ErrUnbindUnknown
	}
	now := s.now()
	if now-a.Created > UnbindWindow {
		return a, ErrUnbindExpired
	}
	err := s.tx(func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `INSERT INTO node_unbind_used(request_id,used_at) VALUES(?,?) ON CONFLICT(request_id) DO NOTHING`, requestID, now)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrUnbindUsed
		}
		return Audit(ctx, tx, a.Owner, "node.unbind_by_mail:"+a.InstanceID+":request="+requestID, now)
	})
	if err != nil {
		return a, err
	}
	if err := s.RemoveNode(a.Owner, a.InstanceID); err != nil && !errors.Is(err, ErrRemoveNotOwner) {
		// Not removed: give the link back so the owner can try again.
		_, _ = s.DB.ExecContext(ctx, `DELETE FROM node_unbind_used WHERE request_id=?`, requestID)
		return a, err
	}
	return a, nil
}

func init() { Schema = append(Schema, AutoConfirmSchema...) }
