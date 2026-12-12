package seatcheckout

// node_reconcile.go — centre seat state follows the node (Kris 2026-12-11,
// recurring: seats the node had already ended stayed 「有效」 on the centre,
// so the account, the sharer page and Desktop showed stale seats and hid
// the live one; Kris had to revoke them by hand).
//
// Root cause: seat_subscriptions only changed on centre events (Stripe,
// manual grant/extend/revoke, admin). The node's own view of each seat
// arrives every node-config exchange in the workspace report
// (nodeconfig/workspace.go: node_seat_workspace, readiness code
// "account_expired" = the node account's access end has passed) but was
// used only for the Desktop SSH profile, never to correct the seat row.
//
// NodeReconcilePass (worker, the seat health ticker) ends an active centre
// seat when the node's fresh report keeps saying it ended:
//
//   - ended:   the report has the seat with account_expired;
//   - missing: the report no longer has a seat the node had applied (an
//     acked grant), and the report cannot have been cut at the node's cap:
//     the node lists only its newest MaxWorkspaceSeats market seats (never
//     deleted, so old seats fall off), hence no "missing" verdict once the
//     report stored that many or the centre ever bound that many seats to
//     the instance (seat_market is insert-only; every node market seat came
//     from one).
//
// Guards against a node that is merely behind: only status active, centre
// period_end still ahead, no unacknowledged delivery for the seat, a
// fresh report (nodeconfig.WorkspaceFresh), and the same state reported
// for at least NodeReconcileGrace after the later of its first sighting
// and the seat's last delivery (a new grant/extend restarts the clock),
// and the node did not reject the seat's latest delivery (centre and node
// disagree: left to seat health and a human, never auto-ended).
//
// Ending = revokeSeat (status revoked, revoke delivery to the node, a paid
// seat's Stripe subscription cancelled now, no refund), never a row
// delete. The reason is kept in seat_node_reconcile (node_expired |
// node_missing), in cancel_reason when it was empty, and in auth_audit
// "seat.node_ended:<reason>:<seat>" (actor system:node-reconcile).

import (
	"context"
	"database/sql"
	"errors"

	"openwises/platform/internal/nodeconfig"
)

// NodeReconcileGrace is how long the node must keep reporting a seat as
// ended before the centre ends it.
const NodeReconcileGrace = 30 * 60

// Node reconcile reasons.
const (
	ReasonNodeExpired = "node_expired"
	ReasonNodeMissing = "node_missing"
)

// NodeReconcileActor is the auth_audit actor of a reconcile end.
const NodeReconcileActor = "system:node-reconcile"

// NodeReconcileSchema is the additive DDL (applied with Schema): one row
// per seat the node reported as ended (state ended|missing, first and
// last report time; live again = state live), ended_at/reason once the
// centre ended it.
var NodeReconcileSchema = []string{
	`CREATE TABLE IF NOT EXISTS seat_node_reconcile(seat_ref TEXT PRIMARY KEY,instance_id TEXT NOT NULL,state TEXT NOT NULL,
    first_seen INTEGER NOT NULL DEFAULT 0,last_seen INTEGER NOT NULL DEFAULT 0,ended_at INTEGER NOT NULL DEFAULT 0,
    reason TEXT NOT NULL DEFAULT '',updated INTEGER NOT NULL)`,
}

func init() { Schema = append(Schema, NodeReconcileSchema...) }

type nodeReport struct {
	at     int64 // 0 = none / stale
	stored int64 // seats of the instance stored from that report
	bound  int64 // seats the centre ever bound to the instance (seat_market)
}

// mayBeCut reports whether the node may have left seats out of the report
// because of its MaxWorkspaceSeats cap.
func (r nodeReport) mayBeCut() bool {
	return r.stored >= nodeconfig.MaxWorkspaceSeats || r.bound >= nodeconfig.MaxWorkspaceSeats
}

// nodeSeatView is the node's view of one seat at its latest fresh report:
// "" unknown, "live", ReasonNodeExpired, ReasonNodeMissing.
func nodeSeatView(ctx context.Context, c *sql.Conn, seat string, rep nodeReport) (string, error) {
	var doc string
	var updated int64
	err := c.QueryRowContext(ctx, `SELECT doc,updated FROM node_seat_workspace WHERE seat_ref=?`, seat).Scan(&doc, &updated)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return "", err
	}
	if err == nil && updated >= rep.at {
		ended, ok := nodeconfig.SeatDocEnded(doc)
		switch {
		case !ok:
			return "", nil
		case ended:
			return ReasonNodeExpired, nil
		}
		return "live", nil
	}
	// Not in the latest report. A capped report may simply have left it out.
	if rep.mayBeCut() {
		return "", nil
	}
	return ReasonNodeMissing, nil
}

// NodeReconcilePass ends active centre seats that their node reports as
// ended (see the file comment). It returns how many seats it ended.
func (s *Service) NodeReconcilePass(ctx context.Context) (int, error) {
	now := s.Now()
	ended, paid := 0, 0
	err := s.Run(true, func(c *sql.Conn) error {
		type seat struct {
			ref, instance, sub string
		}
		rows, err := c.QueryContext(ctx, `SELECT s.seat_ref,s.instance_id,s.subscription_id FROM seat_subscriptions s
JOIN seat_market m ON m.seat_ref=s.seat_ref AND m.instance_id=s.instance_id
WHERE s.status='active' AND s.revoked_at=0 AND s.period_end>? ORDER BY s.seat_ref`, now)
		if err != nil {
			if missingTable(err) {
				return nil
			}
			return err
		}
		var seats []seat
		for rows.Next() {
			var x seat
			if err := rows.Scan(&x.ref, &x.instance, &x.sub); err != nil {
				rows.Close()
				return err
			}
			seats = append(seats, x)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		reports := map[string]nodeReport{}
		for _, x := range seats {
			rep, ok := reports[x.instance]
			if !ok {
				var at int64
				err := c.QueryRowContext(ctx, `SELECT updated FROM node_ssh_host_keys WHERE instance_id=?`, x.instance).Scan(&at)
				if err != nil && !errors.Is(err, sql.ErrNoRows) {
					if missingTable(err) {
						return nil // no workspace reports on this centre
					}
					return err
				}
				if at > 0 && now-at <= nodeconfig.WorkspaceFresh {
					rep.at = at
					if err := c.QueryRowContext(ctx, `SELECT count(*) FROM node_seat_workspace WHERE instance_id=? AND updated>=?`, x.instance, at).Scan(&rep.stored); err != nil {
						return err
					}
					if err := c.QueryRowContext(ctx, `SELECT count(*) FROM seat_market WHERE instance_id=?`, x.instance).Scan(&rep.bound); err != nil {
						return err
					}
				}
				reports[x.instance] = rep
			}
			if rep.at == 0 {
				continue // old agent or silent node: nothing authoritative
			}
			view, err := nodeSeatView(ctx, c, x.ref, rep)
			if err != nil {
				return err
			}
			var pending, lastDelivery, applied, lastRejected int64
			if err := c.QueryRowContext(ctx, `SELECT COALESCE(SUM(CASE WHEN acked_at=0 THEN 1 ELSE 0 END),0),COALESCE(MAX(created),0),
COALESCE(MAX(CASE WHEN kind IN ('grant','grace') AND ack_state IN ('applied','duplicate','paid_review') THEN acked_at ELSE 0 END),0),
COALESCE(MAX(CASE WHEN ack_state='rejected' THEN created ELSE 0 END),0)
FROM seat_deliveries WHERE seat_ref=?`, x.ref).Scan(&pending, &lastDelivery, &applied, &lastRejected); err != nil {
				return err
			}
			if view == ReasonNodeMissing && applied == 0 {
				view = "" // the node never had it: not ended, just not there yet
			}
			if view == "" {
				continue
			}
			var state string
			var first int64
			err = c.QueryRowContext(ctx, `SELECT state,first_seen FROM seat_node_reconcile WHERE seat_ref=?`, x.ref).Scan(&state, &first)
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return err
			}
			if view == "live" {
				if err == nil && state != "live" {
					if _, err := c.ExecContext(ctx, `UPDATE seat_node_reconcile SET state='live',first_seen=0,last_seen=?,updated=? WHERE seat_ref=?`, rep.at, now, x.ref); err != nil {
						return err
					}
				}
				continue
			}
			if errors.Is(err, sql.ErrNoRows) {
				first = rep.at
				if _, err := c.ExecContext(ctx, `INSERT INTO seat_node_reconcile(seat_ref,instance_id,state,first_seen,last_seen,updated) VALUES(?,?,?,?,?,?)`,
					x.ref, x.instance, view, first, rep.at, now); err != nil {
					return err
				}
			} else {
				if state != view || first == 0 {
					first = rep.at
				}
				if _, err := c.ExecContext(ctx, `UPDATE seat_node_reconcile SET instance_id=?,state=?,first_seen=?,last_seen=?,updated=? WHERE seat_ref=?`,
					x.instance, view, first, rep.at, now, x.ref); err != nil {
					return err
				}
			}
			since := max(first, lastDelivery, applied)
			// A rejected latest delivery: the node refused the centre's
			// grant/extend, so its "ended" is a disagreement, not an end.
			if pending > 0 || rep.at-since < NodeReconcileGrace || (lastRejected > 0 && lastRejected >= lastDelivery) {
				continue
			}
			o, err := loadOrder(ctx, c, `order_ref=?`, x.ref)
			if err != nil {
				return err
			}
			if o == nil || o.InstanceID != x.instance {
				continue
			}
			if _, err := c.ExecContext(ctx, `UPDATE seat_subscriptions SET cancel_reason=? WHERE seat_ref=? AND cancel_reason=''`, view, x.ref); err != nil {
				return err
			}
			if err := revokeSeat(ctx, c, o, now); err != nil {
				return err
			}
			if x.sub == "" {
				// No Stripe subscription (manual / gift / one-period):
				// nothing for ProcessActions to do.
				if _, err := c.ExecContext(ctx, `UPDATE seat_subscriptions SET pending_action='' WHERE seat_ref=?`, x.ref); err != nil {
					return err
				}
			} else {
				paid++
			}
			if _, err := c.ExecContext(ctx, `UPDATE seat_node_reconcile SET ended_at=?,reason=?,updated=? WHERE seat_ref=?`, now, view, now, x.ref); err != nil {
				return err
			}
			if _, err := c.ExecContext(ctx, `INSERT INTO auth_audit(actor,action,at) VALUES(?,?,?)`, NodeReconcileActor, "seat.node_ended:"+view+":"+x.ref, now); err != nil {
				return err
			}
			ended++
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	if ended > 0 {
		s.logf("seatcheckout: node reconcile ended %d seat(s) the node reports as ended", ended)
	}
	if paid > 0 {
		if _, perr := s.ProcessActions(ctx); perr != nil {
			s.logf("seatcheckout: node reconcile: pending Stripe actions: %v", perr)
		}
	}
	return ended, nil
}
