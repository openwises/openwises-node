package seatcheckout

// manual_hide.go — 删除 on the sharer's seat list (centre 90, Kris
// 2026-12-06 「为什么仍然不能删除席位」): a row the owner deletes leaves the
// list but nothing is erased (seat_manual, seat_orders, seat_manual_log
// and auth_audit stay; the admin list still shows it). Deleting a seat
// that still runs ends it first (the same revoke as 结束, no refund: a
// manual seat was never paid).

import (
	"context"
	"database/sql"
)

// ManualHideSchema is the additive DDL (applied with Schema).
var ManualHideSchema = []string{
	`CREATE TABLE IF NOT EXISTS seat_manual_hidden(seat_ref TEXT PRIMARY KEY,owner_uid TEXT NOT NULL,actor TEXT NOT NULL,at INTEGER NOT NULL)`,
}

func init() { Schema = append(Schema, ManualHideSchema...) }

// HiddenSeat is a deleted row: its node and plan name (for the share
// plan clean-up).
type HiddenSeat struct{ SeatRef, InstanceID, PlanName string }

// HideManual removes the owner's seat from the list, ending it first
// when it still runs.
func (s *Service) HideManual(seat, actor, owner string) (HiddenSeat, error) {
	var out HiddenSeat
	if err := s.authorizeManual(actor, owner); err != nil {
		return out, err
	}
	err := s.Run(true, func(c *sql.Conn) error {
		ctx, now := context.Background(), s.Now()
		o, status, _, _, _, err := manualSeat(ctx, c, seat, owner)
		if err != nil {
			return err
		}
		if owner != "" {
			if err := manualAccount(ctx, c, owner); err != nil {
				return ErrManualDenied
			}
		}
		if status != "revoked" {
			var end int64
			if err := c.QueryRowContext(ctx, `SELECT period_end FROM seat_subscriptions WHERE seat_ref=?`, seat).Scan(&end); err != nil {
				return err
			}
			if end > now {
				if err := revokeSeat(ctx, c, o, now); err != nil {
					return err
				}
				if _, err := c.ExecContext(ctx, `UPDATE seat_subscriptions SET pending_action='' WHERE seat_ref=?`, seat); err != nil {
					return err
				}
				if err := manualAudit(ctx, c, actor, "manual_revoke", seat, 0, "", now); err != nil {
					return err
				}
			}
		}
		if err := hideRow(ctx, c, seat, owner, actor, now); err != nil {
			return err
		}
		out = HiddenSeat{SeatRef: seat, InstanceID: o.InstanceID, PlanName: o.PlanName}
		return nil
	})
	return out, err
}

func hideRow(ctx context.Context, c *sql.Conn, seat, owner, actor string, now int64) error {
	if _, err := c.ExecContext(ctx, `INSERT INTO seat_manual_hidden(seat_ref,owner_uid,actor,at) VALUES(?,?,?,?) ON CONFLICT(seat_ref) DO NOTHING`, seat, owner, actor, now); err != nil {
		return err
	}
	return manualAudit(ctx, c, actor, "manual_hide", seat, 0, "", now)
}

// HideEndedManual removes every ended or revoked seat of the owner's
// nodes (instance != "": of that node only) from the list
// (「清理已结束」). It returns the rows it removed.
func (s *Service) HideEndedManual(owner, instance, actor string) ([]HiddenSeat, error) {
	if owner == "" {
		return nil, ErrManualOwner
	}
	if err := s.authorizeManual(actor, owner); err != nil {
		return nil, err
	}
	all, err := s.ManualSeatsPage(instance, owner, 0, 500)
	if err != nil {
		return nil, err
	}
	hidden, err := s.hiddenSeats(owner)
	if err != nil {
		return nil, err
	}
	now := s.Now()
	var out []HiddenSeat
	err = s.Run(true, func(c *sql.Conn) error {
		ctx := context.Background()
		for _, x := range all {
			st := ManualSeatState(x, now)
			if hidden[x.SeatRef] || (st != ManualStateEnded && st != ManualStateRevoked) {
				continue
			}
			if err := hideRow(ctx, c, x.SeatRef, owner, actor, now); err != nil {
				return err
			}
			out = append(out, HiddenSeat{SeatRef: x.SeatRef, InstanceID: x.InstanceID, PlanName: x.PlanName})
		}
		return nil
	})
	return out, err
}

// hiddenSeats is the set of deleted rows on the owner's nodes.
func (s *Service) hiddenSeats(owner string) (map[string]bool, error) {
	out := map[string]bool{}
	err := s.Run(false, func(c *sql.Conn) error {
		r, err := c.QueryContext(context.Background(), `SELECT h.seat_ref FROM seat_manual_hidden h JOIN seat_manual x ON x.seat_ref=h.seat_ref
WHERE x.instance_id IN (SELECT instance_id FROM license_authority_bindings WHERE owner_id=?)`, owner)
		if err != nil {
			if missingTable(err) {
				return nil
			}
			return err
		}
		defer r.Close()
		for r.Next() {
			var ref string
			if err := r.Scan(&ref); err != nil {
				return err
			}
			out[ref] = true
		}
		return r.Err()
	})
	return out, err
}

// ManualPlanListed reports whether a seat row the owner still sees (any
// state, not deleted) or a waiting/failed assignment uses the plan named
// planName on instance: a share plan is removed once this is false.
func (s *Service) ManualPlanListed(instance, planName string) (bool, error) {
	var n int64
	err := s.Run(false, func(c *sql.Conn) error {
		ctx := context.Background()
		if err := c.QueryRowContext(ctx, `SELECT count(*) FROM seat_manual x JOIN seat_orders o ON o.order_ref=x.seat_ref
WHERE x.instance_id=? AND lower(o.plan_name)=lower(?) AND x.seat_ref NOT IN (SELECT seat_ref FROM seat_manual_hidden)`, instance, planName).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			return nil
		}
		err := c.QueryRowContext(ctx, `SELECT count(*) FROM seat_manual_pending WHERE instance_id=? AND lower(plan_name)=lower(?)`, instance, planName).Scan(&n)
		if err != nil && missingTable(err) {
			return nil
		}
		return err
	})
	return n > 0, err
}
