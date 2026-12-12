package seatcheckout

// owner_backoffice.go — seat lookups and the percent change of the sharer's
// back office (phase 1, 2026-12-11; portal/desktop_backoffice.go).

import (
	"context"
	"database/sql"
	"errors"

	"openwises/platform/internal/nodeconfig"
)

// OwnerSeatInfo is one seat on an owner's node with its node account ref.
type OwnerSeatInfo struct {
	OwnerSeat
	BuyerRef string
}

// OwnerSeatOf returns seat when it sits on a node whose binding owner
// holds; ErrManualUnknown otherwise (another owner's seat and an unknown
// ref look the same).
func (s *Service) OwnerSeatOf(owner, seat string) (*OwnerSeatInfo, error) {
	if owner == "" || !ValidOrderRef(seat) {
		return nil, ErrManualUnknown
	}
	var x OwnerSeatInfo
	err := s.Run(false, func(c *sql.Conn) error {
		ctx := context.Background()
		var cancel int64
		err := c.QueryRowContext(ctx, `SELECT s.seat_ref,s.instance_id,COALESCE(o.plan_name,''),COALESCE(o.mode,''),s.status,
s.period_end,s.created,s.revoked_at,s.cancel_at_period_end,s.buyer_ref
FROM seat_subscriptions s LEFT JOIN seat_orders o ON o.order_ref=s.seat_ref WHERE s.seat_ref=? AND s.owner_uid=?`, seat, owner).
			Scan(&x.SeatRef, &x.InstanceID, &x.PlanName, &x.Mode, &x.Status, &x.End, &x.Created, &x.RevokedAt, &cancel, &x.BuyerRef)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrManualUnknown
		}
		if err != nil {
			return err
		}
		x.CancelAtEnd = cancel != 0
		bound, err := nodeOwner(ctx, c, x.InstanceID)
		if err != nil {
			return err
		}
		if bound == "" || bound != owner {
			return ErrManualUnknown
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &x, nil
}

// OwnerSeatBuyerRefs maps the seats of owner's node to their node account
// refs.
func (s *Service) OwnerSeatBuyerRefs(owner, instance string) map[string]string {
	out := map[string]string{}
	_ = s.Run(false, func(c *sql.Conn) error {
		rows, err := c.QueryContext(context.Background(), `SELECT seat_ref,buyer_ref FROM seat_subscriptions WHERE instance_id=? AND owner_uid=? LIMIT 500`, instance, owner)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var a, b string
			if rows.Scan(&a, &b) == nil {
				out[a] = b
			}
		}
		return rows.Err()
	})
	return out
}

// OwnerSetSeatPct changes the percent of one hand-assigned seat of owner's
// node in place: the manualseats.set_pct rules (the seat's own assign-only
// plan, at most 100% per AI and window on the node), audited as
// "owner:<id>". The reply is set_pct's: {"ok":true,…} or {"error":code,…}.
func (s *Service) OwnerSetSeatPct(ctx context.Context, nc *nodeconfig.Service, db *sql.DB, owner, seat string, pct any) (map[string]any, error) {
	if nc == nil || db == nil || owner == "" {
		return nil, errManualRequest
	}
	if s.manualSeatOwner(seat) != owner {
		return map[string]any{"error": ErrManualUnknown.Code, "seat": seat}, nil
	}
	m := ManualManager{DB: db, NodeConfig: nc}
	return m.setPct(ctx, s, map[string]any{"seat": seat, "limits_pct": pct}, "owner:"+owner)
}
