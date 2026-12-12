package seatcheckout

// manual_pending.go — assign a hand-shared seat on a plan the node has not
// published yet (coordinator 2026-12-06, 「分配席位」 with an inline
// 新建份额). The sharer saves an assign-only plan on the centre and assigns
// in the same step; the node learns the plan with its next node-config
// exchange and publishes its offer with the next offers report (about a
// minute). Until then the seat waits here as 「生效中，约1分钟」; it becomes
// a normal manual seat (GrantManual, same seat ref) as soon as an offer
// with the plan's name appears, with no second user action:
//   - on the node's offers report (hubroutes OffersAfter hook),
//   - on the worker's manual pass (fallback),
//   - when the sharer opens the seat page.
// A grant refused by then (node full, account disabled, …) leaves the row
// as failed with the reason; a row still waiting after 24 h fails with
// offer_timeout. The sharer can cancel a waiting or failed row.

import (
	"context"
	"database/sql"
	"errors"
	"strings"
)

// ManualPendingSchema is the additive DDL (applied with Schema).
var ManualPendingSchema = []string{
	`CREATE TABLE IF NOT EXISTS seat_manual_pending(seat_ref TEXT PRIMARY KEY,instance_id TEXT NOT NULL,plan_name TEXT NOT NULL,
    email TEXT NOT NULL,owner_uid TEXT NOT NULL,actor TEXT NOT NULL,note TEXT NOT NULL DEFAULT '',start_at INTEGER NOT NULL,end_at INTEGER NOT NULL,
    state TEXT NOT NULL,code TEXT NOT NULL DEFAULT '',created INTEGER NOT NULL,updated INTEGER NOT NULL)`,
	`CREATE INDEX IF NOT EXISTS seat_manual_pending_instance ON seat_manual_pending(instance_id,state)`,
	`CREATE INDEX IF NOT EXISTS seat_manual_pending_owner ON seat_manual_pending(owner_uid,created)`,
}

// Pending states.
const (
	PendingWaiting = "waiting"
	PendingFailed  = "failed"
)

// pendingTimeout: a plan the node never publishes fails after a day.
const pendingTimeout = 86400

// ErrPendingTimeout is the reason of a row whose plan never appeared.
var ErrPendingTimeout = &Error{"offer_timeout", "节点一直没有发布这个份额（节点离线？），请检查节点后重新分配。", "The node never published this share (is it offline?). Check the node and assign again."}

// ManualPending is one waiting or failed assignment.
type ManualPending struct {
	SeatRef, InstanceID, PlanName, Email, Note, State, Code string
	Start, End, Created                                     int64
}

// GrantManualPlan assigns a manual seat on the plan named planName of the
// node. With the plan's offer already published it is GrantManual; else the
// seat waits (state waiting) until the node publishes it. It returns the
// seat ref and whether the seat is active now.
func (s *Service) GrantManualPlan(g ManualGrant, planName string) (string, bool, error) {
	planName = strings.TrimSpace(planName)
	if planName == "" {
		return "", false, ErrManualPlan
	}
	g.Email = strings.ToLower(strings.TrimSpace(g.Email))
	g.Note = strings.TrimSpace(g.Note)
	if !manualNote(g.Note) {
		return "", false, ErrManualNote
	}
	if g.Email == "" || len(g.Email) > 254 || !strings.Contains(g.Email, "@") {
		return "", false, ErrNoAccount
	}
	if err := s.authorizeManual(g.Actor, g.Owner); err != nil {
		return "", false, err
	}
	now := s.Now()
	if g.Start <= 0 || g.End <= g.Start || g.End <= now || g.End > now+ManualMaxSeconds {
		return "", false, ErrManualDates
	}
	g.InstanceID = s.resolve(g.InstanceID)
	offer, err := s.offerByName(g.InstanceID, planName)
	if err != nil {
		return "", false, err
	}
	if offer > 0 {
		g.OfferID = offer
		ref, err := s.GrantManual(g)
		return ref, err == nil, err
	}
	ref := newRef()
	err = s.Run(true, func(c *sql.Conn) error {
		ctx := context.Background()
		if err := checkNode(ctx, c, g.InstanceID, g.Owner, now); err != nil {
			return err
		}
		var customer string
		err := c.QueryRowContext(ctx, `SELECT id FROM accounts WHERE lower(email)=?`, g.Email).Scan(&customer)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNoAccount
		}
		if err != nil {
			return err
		}
		if err := manualAccount(ctx, c, customer); err != nil {
			return err
		}
		_, err = c.ExecContext(ctx, `INSERT INTO seat_manual_pending(seat_ref,instance_id,plan_name,email,owner_uid,actor,note,start_at,end_at,state,created,updated)
 VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`, ref, g.InstanceID, planName, g.Email, g.Owner, g.Actor, g.Note, g.Start, g.End, PendingWaiting, now, now)
		if err != nil {
			return err
		}
		return manualAudit(ctx, c, g.Actor, "manual_grant_pending", ref, g.End, planName, now)
	})
	if err != nil {
		return "", false, err
	}
	return ref, false, nil
}

// offerByName is the id of the node's published offer named name (0 = none yet).
func (s *Service) offerByName(instance, name string) (int64, error) {
	var id int64
	err := s.Run(false, func(c *sql.Conn) error {
		_, offers, err := snapshotOffers(context.Background(), c, instance)
		if err != nil {
			return err
		}
		for _, o := range offers {
			if strings.EqualFold(strings.TrimSpace(o.Name), name) && o.Seats >= 1 {
				id = o.ID
			}
		}
		return nil
	})
	return id, err
}

// ActivatePendingManual turns waiting rows of the node (all nodes for "")
// into manual seats once their plan's offer is published. It returns how
// many became active.
func (s *Service) ActivatePendingManual(ctx context.Context, instance string) (int, error) {
	var rows []ManualPending
	var owners, actors []string
	err := s.Run(false, func(c *sql.Conn) error {
		q := `SELECT seat_ref,instance_id,plan_name,email,note,start_at,end_at,created,owner_uid,actor FROM seat_manual_pending WHERE state=?`
		args := []any{PendingWaiting}
		if instance != "" {
			q += ` AND instance_id=?`
			args = append(args, instance)
		}
		r, err := c.QueryContext(ctx, q+` ORDER BY created LIMIT 200`, args...)
		if err != nil {
			if missingTable(err) {
				return nil
			}
			return err
		}
		defer r.Close()
		for r.Next() {
			var x ManualPending
			var o, a string
			if err := r.Scan(&x.SeatRef, &x.InstanceID, &x.PlanName, &x.Email, &x.Note, &x.Start, &x.End, &x.Created, &o, &a); err != nil {
				return err
			}
			rows = append(rows, x)
			owners, actors = append(owners, o), append(actors, a)
		}
		return r.Err()
	})
	if err != nil {
		return 0, err
	}
	n := 0
	now := s.Now()
	for i, x := range rows {
		offer, err := s.offerByName(x.InstanceID, x.PlanName)
		if err != nil {
			return n, err
		}
		if offer == 0 {
			if now-x.Created > pendingTimeout {
				_ = s.setPending(x.SeatRef, PendingFailed, ErrPendingTimeout.Code)
			}
			continue
		}
		start := x.Start
		if start < now {
			start = now // a waiting seat starts when it activates
		}
		resume := *s
		resume.manualResume = strings.HasPrefix(actors[i], OperatorActorPrefix) && owners[i] != ""
		_, gerr := resume.GrantManual(ManualGrant{Ref: x.SeatRef, InstanceID: x.InstanceID, OfferID: offer, Email: x.Email, Start: start, End: x.End,
			Note: x.Note, Actor: actors[i], Owner: owners[i]})
		var se *Error
		switch {
		case gerr == nil:
			n++
			_ = s.Run(true, func(c *sql.Conn) error {
				_, err := c.ExecContext(ctx, `DELETE FROM seat_manual_pending WHERE seat_ref=?`, x.SeatRef)
				return err
			})
		case errors.As(gerr, &se):
			_ = s.setPending(x.SeatRef, PendingFailed, se.Code)
		default:
			s.logf("seatcheckout: pending manual seat %s: %v", x.SeatRef, gerr)
		}
	}
	return n, nil
}

func (s *Service) setPending(ref, state, code string) error {
	return s.Run(true, func(c *sql.Conn) error {
		_, err := c.ExecContext(context.Background(), `UPDATE seat_manual_pending SET state=?,code=?,updated=? WHERE seat_ref=?`, state, code, s.Now(), ref)
		return err
	})
}

// ManualPendingOf lists the owner's waiting and failed rows (newest first).
func (s *Service) ManualPendingOf(owner string) ([]ManualPending, error) {
	var out []ManualPending
	err := s.Run(false, func(c *sql.Conn) error {
		r, err := c.QueryContext(context.Background(), `SELECT seat_ref,instance_id,plan_name,email,note,start_at,end_at,created,state,code
 FROM seat_manual_pending WHERE owner_uid=? ORDER BY created DESC LIMIT 100`, owner)
		if err != nil {
			if missingTable(err) {
				return nil
			}
			return err
		}
		defer r.Close()
		for r.Next() {
			var x ManualPending
			if err := r.Scan(&x.SeatRef, &x.InstanceID, &x.PlanName, &x.Email, &x.Note, &x.Start, &x.End, &x.Created, &x.State, &x.Code); err != nil {
				return err
			}
			out = append(out, x)
		}
		return r.Err()
	})
	return out, err
}

// CancelManualPending removes the owner's waiting or failed row.
func (s *Service) CancelManualPending(ref, owner, actor string) error {
	return s.Run(true, func(c *sql.Conn) error {
		ctx := context.Background()
		res, err := c.ExecContext(ctx, `DELETE FROM seat_manual_pending WHERE seat_ref=? AND owner_uid=?`, ref, owner)
		if err != nil {
			return err
		}
		if k, _ := res.RowsAffected(); k == 0 {
			return ErrManualUnknown
		}
		return manualAudit(ctx, c, actor, "manual_grant_pending_cancel", ref, 0, "", s.Now())
	})
}

func init() { Schema = append(Schema, ManualPendingSchema...) }
