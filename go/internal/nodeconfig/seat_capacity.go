package nodeconfig

// seat_capacity.go — THE 「可售 N 席」 figure of a node (batch 4,
// 2026-12-04). One server-side function; the /network node page and card
// (directory.SeatFigure), the sharer hub card and the Desktop API field
// seats_available all read it, never their own arithmetic.
//
//	available = limit − in use − reserved (never below 0)
//
// limit: the node's Claude seat limit (4 per Max, 8 per Ultra, or the
// platform override such as Hanoi), lowered to the sum of its capped
// plans when every plan is capped and that sum is smaller.
// in use: CapacityUsed (paid and manual seats of real buyers plus
// node-local buyers). An accepted gift is a manual seat, so it is already
// here and never subtracted again.
// reserved: a pending (not yet accepted) gift holds one seat. A declined,
// withdrawn or revoked gift reserves nothing.

import (
	"context"
	"database/sql"
	"errors"
)

// SeatCapacity is one node's seat capacity.
type SeatCapacity struct {
	Limit, Used, Reserved, Available int64
	// Gifts: the node's pending or accepted gift seats (badge 「赠送 N」).
	Gifts int64
	// Known: the node has reported its accounts or has an override.
	Known bool
}

// claudeLimitQ is ClaudeLimit on any Querier: the override, else the
// latest report's 4 per Max / 8 per Ultra (known=false without either).
func claudeLimitQ(ctx context.Context, q Querier, instance string) (int64, bool) {
	var n int64
	err := q.QueryRowContext(ctx, `SELECT seat_limit FROM node_claude_limit_override WHERE instance_id=?`, instance).Scan(&n)
	if err == nil && n > 0 {
		return n, true
	}
	r := latestSeatReport(ctx, q, instance)
	return r.ClaudeLimit(), r != nil
}

// PendingGiftSeats is the seats held by instance's pending gifts.
func PendingGiftSeats(ctx context.Context, q Querier, instance string) (int64, error) {
	var n int64
	err := q.QueryRowContext(ctx, `SELECT count(*) FROM seat_gifts WHERE instance_id=? AND status='pending'`, instance).Scan(&n)
	if err != nil && (missingTable(err) || errors.Is(err, sql.ErrNoRows)) {
		return 0, nil
	}
	return n, err
}

// NodeSeatCapacity computes instance's seat capacity at now.
func NodeSeatCapacity(ctx context.Context, q Querier, instance string, now int64) (SeatCapacity, error) {
	var c SeatCapacity
	c.Limit, c.Known = claudeLimitQ(ctx, q, instance)
	var planSum, uncapped int64
	if q.QueryRowContext(ctx, `SELECT COALESCE(SUM(max_seats_total),0),COALESCE(SUM(CASE WHEN max_seats_total=0 THEN 1 ELSE 0 END),0) FROM node_plans WHERE instance_id=?`, instance).Scan(&planSum, &uncapped) == nil &&
		uncapped == 0 && planSum > 0 && planSum < c.Limit {
		c.Limit = planSum
	}
	used, err := CapacityUsed(ctx, q, instance, now)
	if err != nil {
		return c, err
	}
	reserved, err := PendingGiftSeats(ctx, q, instance)
	if err != nil {
		return c, err
	}
	c.Used, c.Reserved = max(used, 0), reserved
	if err := q.QueryRowContext(ctx, `SELECT count(*) FROM seat_gifts WHERE instance_id=? AND status IN ('pending','active')`, instance).Scan(&c.Gifts); err != nil && !missingTable(err) {
		return c, err
	}
	c.Available = max(c.Limit-c.Used-c.Reserved, 0)
	return c, nil
}
