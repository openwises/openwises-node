package seatcheckout

// owner_transfer.go — admin node transfer (2026-11-27). A seat order
// keeps the owner it was bought from (seat_orders.owner_uid is part of
// the Stripe metadata every later invoice is matched against), so a
// transfer never rewrites it. Instead the transfer log decides who earns
// a payment: a payment of an order bought before a transfer of its node,
// paid at or after that transfer, goes to the owner the node was moved
// to (the latest such transfer). Everything paid before the transfer
// stays with the old owner.

import (
	"context"
	"database/sql"
)

// OwnerTransferSchema is the additive DDL of the transfer log (customer
// plane; written by portal.Accounts.TransferNode only).
const OwnerTransferSchema = `CREATE TABLE IF NOT EXISTS node_owner_transfers(id TEXT PRIMARY KEY,instance_id TEXT NOT NULL,
    from_uid TEXT NOT NULL,to_uid TEXT NOT NULL,at INTEGER NOT NULL,seats_moved INTEGER NOT NULL DEFAULT 0,
    seats INTEGER NOT NULL DEFAULT 0,reason TEXT NOT NULL DEFAULT '',actor TEXT NOT NULL)`

// PayoutOwnerOn is the sharer who earns a payment of order ref at paidAt
// (inside c): the owner of the latest transfer of the order's node made
// after the order was created and at or before paidAt, else fallback
// (the order's owner). A store without the log answers fallback.
func PayoutOwnerOn(ctx context.Context, c *sql.Conn, ref string, paidAt int64, fallback string) string {
	var to string
	err := c.QueryRowContext(ctx, `SELECT t.to_uid FROM node_owner_transfers t JOIN seat_orders o ON o.instance_id=t.instance_id
 WHERE o.order_ref=? AND t.at>=o.created AND t.at<=? ORDER BY t.at DESC,t.id DESC LIMIT 1`, ref, paidAt).Scan(&to)
	if err != nil || to == "" {
		return fallback
	}
	return to
}

// payoutOwner is PayoutOwnerOn in its own read.
func (s *Service) payoutOwner(ctx context.Context, o *Order, paidAt int64) string {
	owner := o.OwnerUID
	_ = s.Run(false, func(c *sql.Conn) error {
		owner = PayoutOwnerOn(ctx, c, o.Ref, paidAt, o.OwnerUID)
		return nil
	})
	return owner
}
