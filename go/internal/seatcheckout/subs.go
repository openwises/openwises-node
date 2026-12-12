package seatcheckout

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"sync"

	"openwises/platform/internal/instanceoffers"
)

// subs.go — #39 phase C: seat subscription upkeep.
//
// Pending Stripe actions (seat_subscriptions.pending_action):
//   - cancel_at_period_end: buyer self-cancel (via the instance channel)
//     or the health pass; the seat runs to the paid period end.
//   - cancel_now: full refund or lost dispute (the seat is revoked).
//
// ProcessActions makes those calls (after a webhook, after an exchange
// with buyer cancels, and on every worker pass); a failure is counted
// and retried, up to MaxActionAttempts, then left for an administrator
// (action_error says why). Without the API key nothing is called.
//
// HealthPass (worker): a renewing seat whose node has had no heartbeat
// for HealthStaleSeconds, whose binding is no longer active, or whose
// plan was withdrawn from the public snapshot or changed price /
// currency gets cancel_at_period_end (a plan that is only sold out —
// sold_out, or disabled by the node while still on sale in the centre's
// plan editor — keeps renewing), so buyers are not charged again
// for a dead or changed node. The sharer sees it in the audit trail
// (auth_audit "seat.renewal_stopped:<reason>:<seat>"); a silent node is
// also mailed by the node alerts (#31).

// HealthStaleSeconds is how long a node may stay without a heartbeat
// before its seats stop renewing.
const HealthStaleSeconds = 24 * 3600

// MaxActionAttempts caps automatic retries of one Stripe action.
const MaxActionAttempts = 20

// Seat is one seat subscription row (tests and admin views).
type Seat struct {
	Ref, SubscriptionID, InstanceID, BuyerRef, Status, CancelReason, PendingAction, ActionError string
	PeriodEnd, CancelAtPeriodEnd, ActionAttempts, RevokedAt                                     int64
}

// LoadSeat reads one seat (nil when unknown).
func (s *Service) LoadSeat(ref string) (*Seat, error) {
	var out *Seat
	err := s.Run(false, func(c *sql.Conn) error {
		var x Seat
		err := c.QueryRowContext(context.Background(), `SELECT seat_ref,subscription_id,instance_id,buyer_ref,status,cancel_reason,pending_action,
action_error,period_end,cancel_at_period_end,action_attempts,revoked_at FROM seat_subscriptions WHERE seat_ref=?`, ref).Scan(
			&x.Ref, &x.SubscriptionID, &x.InstanceID, &x.BuyerRef, &x.Status, &x.CancelReason, &x.PendingAction, &x.ActionError,
			&x.PeriodEnd, &x.CancelAtPeriodEnd, &x.ActionAttempts, &x.RevokedAt)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err == nil {
			out = &x
		}
		return err
	})
	return out, err
}

// ProcessActions makes the pending Stripe calls; it returns how many
// succeeded.
// actionsMu makes ProcessActions single-flight in this process: the
// /account/subscriptions handlers kick a pass right after queuing an
// action while the worker ticker may run one too, and two passes over the
// same pending row would call Stripe twice.
var actionsMu sync.Mutex

func (s *Service) ProcessActions(ctx context.Context) (int, error) {
	actionsMu.Lock()
	defer actionsMu.Unlock()
	key, ok := LoadKey(s.Root)
	if !ok {
		return 0, nil
	}
	type job struct{ seat, sub, action, instance string }
	var jobs []job
	if err := s.Run(false, func(c *sql.Conn) error {
		rows, err := c.QueryContext(ctx, `SELECT seat_ref,subscription_id,pending_action,instance_id FROM seat_subscriptions
WHERE pending_action<>'' AND subscription_id<>'' AND action_attempts<? ORDER BY updated LIMIT 50`, MaxActionAttempts)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var j job
			if err := rows.Scan(&j.seat, &j.sub, &j.action, &j.instance); err != nil {
				return err
			}
			jobs = append(jobs, j)
		}
		return rows.Err()
	}); err != nil {
		return 0, err
	}
	done := 0
	for _, j := range jobs {
		var err error
		switch j.action {
		case "cancel_now":
			err = s.client().CancelSubscription(ctx, key, j.sub)
		case "cancel_at_period_end":
			err = s.client().SetCancelAtPeriodEnd(ctx, key, j.sub)
		case "resume":
			if r, ok := s.client().(RenewalResumer); ok {
				err = r.ResumeSubscription(ctx, key, j.sub)
			} else {
				err = errors.New("client cannot resume")
			}
		default:
			err = errors.New("unknown action")
		}
		now := s.Now()
		werr := s.Run(true, func(c *sql.Conn) error {
			if err != nil {
				_, e := c.ExecContext(ctx, `UPDATE seat_subscriptions SET action_attempts=action_attempts+1,action_error=?,updated=? WHERE seat_ref=? AND pending_action=?`,
					truncateRunes(err.Error(), 300), now, j.seat, j.action)
				return e
			}
			if j.action == "resume" {
				_, e := c.ExecContext(ctx, `UPDATE seat_subscriptions SET pending_action='',action_error='',cancel_at_period_end=0,cancel_reason='',updated=? WHERE seat_ref=? AND pending_action='resume'`, now, j.seat)
				return e
			}
			res, e := c.ExecContext(ctx, `UPDATE seat_subscriptions SET pending_action='',action_error='',cancel_at_period_end=1,updated=? WHERE seat_ref=? AND pending_action=?`,
				now, j.seat, j.action)
			if e != nil || j.action != "cancel_at_period_end" {
				return e
			}
			// The instance learns that the seat stops renewing (the
			// subscription.updated webhook then finds the flag set).
			if n, _ := res.RowsAffected(); n == 1 {
				var end int64
				_ = c.QueryRowContext(ctx, `SELECT period_end FROM seat_subscriptions WHERE seat_ref=?`, j.seat).Scan(&end)
				return queueDelivery(ctx, c, deriveRef("cancel-request", j.seat), j.seat, j.instance, KindCancelRenewal, "", end, now)
			}
			return nil
		})
		if werr != nil {
			return done, werr
		}
		if err != nil {
			s.logf("seatcheckout: %s on seat %s failed: %v", j.action, j.seat, err)
			continue
		}
		done++
	}
	if n, err := s.processPauses(ctx); err != nil {
		return done + n, err
	} else {
		done += n
	}
	return done, nil
}

// HealthPass stops the renewal of seats on dead or changed nodes and
// then makes the pending Stripe calls. It returns how many seats it
// newly marked.
func (s *Service) HealthPass(ctx context.Context) (int, error) {
	now := s.Now()
	marked := 0
	err := s.Run(true, func(c *sql.Conn) error {
		type seat struct {
			ref, instance, owner string
			offer, price         int64
			currency, period     string
		}
		var seats []seat
		rows, err := c.QueryContext(ctx, `SELECT s.seat_ref,s.instance_id,s.owner_uid,s.offer_id,o.price_minor,o.currency,o.period FROM seat_subscriptions s
JOIN seat_orders o ON o.order_ref=s.seat_ref WHERE s.status IN ('active','past_due','incomplete') AND s.cancel_at_period_end=0 AND s.pending_action=''`)
		if err != nil {
			return err
		}
		for rows.Next() {
			var x seat
			if err := rows.Scan(&x.ref, &x.instance, &x.owner, &x.offer, &x.price, &x.currency, &x.period); err != nil {
				rows.Close()
				return err
			}
			seats = append(seats, x)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for _, x := range seats {
			reason, err := seatHealth(ctx, c, x.instance, x.owner, x.offer, x.price, x.currency, x.period, now)
			if err != nil {
				return err
			}
			if reason == "" {
				continue
			}
			if _, err := c.ExecContext(ctx, `UPDATE seat_subscriptions SET pending_action='cancel_at_period_end',cancel_reason=?,action_attempts=0,updated=?
WHERE seat_ref=? AND pending_action=''`, reason, now, x.ref); err != nil {
				return err
			}
			if _, err := c.ExecContext(ctx, `INSERT INTO auth_audit VALUES(?,?,?)`, x.owner, "seat.renewal_stopped:"+reason+":"+x.ref, now); err != nil {
				return err
			}
			marked++
		}
		return nil
	})
	if err != nil {
		return marked, err
	}
	if marked > 0 {
		s.logf("seatcheckout: health pass stopped renewal of %d seat(s)", marked)
	}
	_, err = s.ProcessActions(ctx)
	return marked, err
}

// seatHealth returns why a seat must stop renewing ("" = healthy).
func seatHealth(ctx context.Context, c *sql.Conn, instance, owner string, offerID, price int64, currency, period string, now int64) (string, error) {
	var hb sql.NullInt64
	err := c.QueryRowContext(ctx, `SELECT MAX(last_issued_at) FROM instance_registrations WHERE instance_id=?`, instance).Scan(&hb)
	if err != nil && !errors.Is(err, sql.ErrNoRows) && !missingTable(err) {
		return "", err
	}
	if !hb.Valid || now-hb.Int64 > HealthStaleSeconds {
		return "node_offline", nil
	}
	var bOwner, status string
	var end int64
	err = c.QueryRowContext(ctx, `SELECT owner_id,status,entitlement_end FROM license_authority_bindings WHERE instance_id=?`, instance).Scan(&bOwner, &status, &end)
	if errors.Is(err, sql.ErrNoRows) || (err != nil && missingTable(err)) {
		return "binding_inactive", nil
	}
	if err != nil {
		return "", err
	}
	if status != "active" || now >= end || bOwner != owner {
		return "binding_inactive", nil
	}
	var raw string
	err = c.QueryRowContext(ctx, `SELECT offers FROM instance_public_offers WHERE instance_id=?`, instance).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) || (err != nil && missingTable(err)) {
		return "offer_withdrawn", nil
	}
	if err != nil {
		return "", err
	}
	var offers []instanceoffers.Offer
	if json.Unmarshal([]byte(raw), &offers) != nil {
		return "offer_withdrawn", nil
	}
	for _, o := range offers {
		if o.ID != offerID {
			continue
		}
		if !o.Enabled && !o.SoldOut {
			// An older node marks a full plan only by enabled=false; for a
			// main-site plan the centre's own editor says whether the
			// sharer took it off sale (withdrawn) or it is just full.
			onSale, err := managedPlanOnSale(ctx, c, instance, o.PlanID, o.Name)
			if err != nil {
				return "", err
			}
			if !onSale {
				continue // another offer row may carry the same id enabled
			}
		}
		if o.PriceMinor != price || !strings.EqualFold(o.Currency, currency) || o.Period != period {
			return "price_changed", nil
		}
		return "", nil
	}
	return "offer_withdrawn", nil
}

// managedPlanOnSale reports whether the main-site plan planID of the
// instance is still on sale in the centre's plan editor (node_plans):
// a disabled offer whose plan is on sale there was taken off sale by
// the node's seat cap (sold out), not by the sharer. A node-local plan
// (no node_plans row) is never on sale here.
// The row is matched as in nodeconfig capacity.go.
func managedPlanOnSale(ctx context.Context, c *sql.Conn, instance string, planID int64, name string) (bool, error) {
	if planID <= 0 {
		return false, nil
	}
	// Same match as nodeconfig capacity.go: the linked plan id, or a plan
	// created on the main site that still has plan_id 0, by name.
	var enabled int64
	err := c.QueryRowContext(ctx, `SELECT enabled FROM node_plans WHERE instance_id=? AND (plan_id=? OR (plan_id=0 AND name=?))
ORDER BY plan_id DESC LIMIT 1`, instance, planID, name).Scan(&enabled)
	if errors.Is(err, sql.ErrNoRows) || (err != nil && missingTable(err)) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return enabled == 1, nil
}
