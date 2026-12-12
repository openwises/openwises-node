package seatcheckout

// Sharer side of 「手动分配席位」 (Kris 2026-11-21: same UX as the admin
// redesign, only the sharer's own nodes). Everything here is scoped by
// the owner's account id on the server: the list reads only seats on
// nodes whose binding the owner holds, the picker only those nodes, and
// grant / extend / revoke go through GrantManual / ExtendManual /
// RevokeManual with Owner set, which re-check the binding owner inside
// the write transaction.

import (
	"context"
	"database/sql"
	"errors"
	"sort"
	"strings"
)

// ErrManualOwner is returned for an empty owner (never "all nodes").
var ErrManualOwner = errors.New("seatcheckout: owner required")

// FilterManualList applies a list query to seats: state per row, the
// per-tab counts (soon also counts as active), the search over e-mail,
// plan, note and place, and the order (ending soonest first; ended and
// revoked last, newest first). includeTest false drops test data.
func FilterManualList(all []ManualSeat, places map[string]ManualPlace, q ManualListQuery, now int64) ([]ManualListItem, map[string]int) {
	counts := map[string]int{}
	needle := strings.ToLower(strings.TrimSpace(q.Q))
	var rows []ManualListItem
	for _, x := range all {
		it := ManualListItem{ManualSeat: x, Place: places[x.InstanceID], State: ManualSeatState(x, now)}
		it.Test = ManualTestData(x.Email, x.PlanName, it.Place.Country)
		if it.Test && !q.Test {
			continue
		}
		if needle != "" && !strings.Contains(strings.ToLower(strings.Join([]string{x.Email, x.PlanName, x.Note, it.Place.Hostname, it.Place.City, it.Place.CityEn, it.Place.Country}, " ")), needle) {
			continue
		}
		counts[""]++
		counts[it.State]++
		if it.State == ManualStateSoon {
			counts[ManualStateActive]++
		}
		if q.Status != "" && q.Status != it.State && !(q.Status == ManualStateActive && it.State == ManualStateSoon) {
			continue
		}
		rows = append(rows, it)
	}
	rank := func(st string) int {
		if st == ManualStateEnded || st == ManualStateRevoked {
			return 1
		}
		return 0
	}
	sort.SliceStable(rows, func(i, j int) bool {
		a, b := rows[i], rows[j]
		if rank(a.State) != rank(b.State) {
			return rank(a.State) < rank(b.State)
		}
		if rank(a.State) == 1 {
			return a.End > b.End
		}
		return a.End < b.End
	})
	return rows, counts
}

// ManualOwnerList is the sharer's list: manual seats on owner's nodes
// only (instance != "": only that one of them), filtered and counted.
// Test data is shown (it is the owner's own) and marked.
func (s *Service) ManualOwnerList(owner, instance string, q ManualListQuery) ([]ManualListItem, map[string]int, error) {
	if owner == "" {
		return nil, nil, ErrManualOwner
	}
	all, err := s.ManualSeatsPage(instance, owner, 0, 500)
	if err != nil {
		return nil, nil, err
	}
	// centre 90: rows the owner deleted stay out of the list.
	hidden, err := s.hiddenSeats(owner)
	if err != nil {
		return nil, nil, err
	}
	ids := make([]string, 0, len(all))
	kept := all[:0]
	for _, x := range all {
		if hidden[x.SeatRef] {
			continue
		}
		kept = append(kept, x)
		ids = append(ids, x.InstanceID)
	}
	all = kept
	q.Test = true
	rows, counts := FilterManualList(all, s.ManualPlaces(ids), q, s.Now())
	return rows, counts, nil
}

// ManualOwnerPickNodes lists the owner's assignable nodes with the
// picker facts (online, seats used / cap, plans, why not usable).
func (s *Service) ManualOwnerPickNodes(owner string) ([]ManualPickNode, error) {
	if owner == "" {
		return nil, ErrManualOwner
	}
	nodes, err := s.ManualNodes(owner)
	if err != nil {
		return nil, err
	}
	out := make([]ManualPickNode, 0, len(nodes))
	for _, n := range nodes {
		out = append(out, s.manualPickFacts(n, owner))
	}
	return out, nil
}

// manualPickFacts fills one node's picker facts (best effort reads).
func (s *Service) manualPickFacts(n ManualNode, owner string) ManualPickNode {
	p := ManualPickNode{ManualNode: n, Test: n.Country == "" || n.Country == "ZZ", CityEn: s.cityEn(n.Hostname)}
	p.Online = s.NodeOnline(n.InstanceID)
	_, plans, err := s.ManualPlans(n.InstanceID, owner)
	if err == nil {
		p.Plans = len(plans)
		for _, pl := range plans {
			if pl.Limited {
				p.Limited = true
				p.Cap += pl.Max
				p.Used += pl.Sold
			}
			if !pl.Limited || pl.Remaining >= max(pl.Seats, 1) {
				p.Free = true
			}
		}
	}
	switch {
	case p.Plans == 0:
		p.UnusableReason = "no_plans"
	case !p.Free:
		p.UnusableReason = "full"
	}
	return p
}

// NodeOnlineWindow is how recent a heartbeat (or market poll) must be
// for a node to count as online.
const NodeOnlineWindow = 15 * 60

// NodeOnline reports a heartbeat or market poll within NodeOnlineWindow.
func (s *Service) NodeOnline(instance string) bool {
	return s.NodeLastSeen(instance) >= s.Now()-NodeOnlineWindow
}

// NodeLastSeen is the node's latest heartbeat or market poll (0 = never).
func (s *Service) NodeLastSeen(instance string) int64 {
	var seen int64
	_ = s.Run(false, func(c *sql.Conn) error {
		ctx := context.Background()
		var v int64
		if c.QueryRowContext(ctx, `SELECT COALESCE(max(last_issued_at),0) FROM instance_registrations WHERE instance_id=?`, instance).Scan(&v) == nil {
			seen = v
		}
		return nil
	})
	_ = s.Run(false, func(c *sql.Conn) error {
		var v int64
		if c.QueryRowContext(context.Background(), `SELECT seen FROM instance_market WHERE instance_id=?`, instance).Scan(&v) == nil && v > seen {
			seen = v
		}
		return nil
	})
	return seen
}

// OwnerSeat is one seat (paid or manual) on an owner's node, as the
// node detail's 席位 tab lists it.
type OwnerSeat struct {
	SeatRef, InstanceID, Email, PlanName, Mode, Status string
	Seats, End, Created, RevokedAt                     int64
	CancelAtEnd                                        bool
}

// OwnerSeatState is "active" | "soon" | "ending" (paid, will not renew)
// | "ended" | "revoked" for a seat at now.
func OwnerSeatState(x OwnerSeat, now int64) string {
	switch {
	case x.Status == "revoked" || x.RevokedAt > 0:
		return ManualStateRevoked
	case x.End > 0 && x.End <= now, x.Status == "canceled" || x.Status == "ended" || x.Status == "expired":
		return ManualStateEnded
	case x.End > 0 && x.End-now <= 7*86400:
		return ManualStateSoon
	}
	return ManualStateActive
}

// OwnerNodeSeats lists every seat of instance (paid and manual, newest
// first, <= 500) when owner holds the node's binding; ErrManualNode
// otherwise.
func (s *Service) OwnerNodeSeats(owner, instance string) ([]OwnerSeat, error) {
	if owner == "" {
		return nil, ErrManualOwner
	}
	var out []OwnerSeat
	err := s.Run(false, func(c *sql.Conn) error {
		ctx := context.Background()
		bound, err := nodeOwner(ctx, c, instance)
		if err != nil {
			return err
		}
		if bound == "" || bound != owner {
			return ErrManualNode
		}
		rows, err := c.QueryContext(ctx, `SELECT s.seat_ref,s.instance_id,COALESCE(a.email,''),COALESCE(o.plan_name,''),COALESCE(o.mode,''),s.status,
COALESCE(o.seats,1),s.period_end,s.created,s.revoked_at,s.cancel_at_period_end
FROM seat_subscriptions s LEFT JOIN seat_orders o ON o.order_ref=s.seat_ref
LEFT JOIN market_buyers b ON b.buyer_ref=s.buyer_ref LEFT JOIN accounts a ON a.id=b.customer_id
WHERE s.instance_id=? AND s.owner_uid=? ORDER BY s.created DESC,s.seat_ref LIMIT 500`, instance, owner)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var x OwnerSeat
			var cancel int64
			if err := rows.Scan(&x.SeatRef, &x.InstanceID, &x.Email, &x.PlanName, &x.Mode, &x.Status, &x.Seats, &x.End, &x.Created, &x.RevokedAt, &cancel); err != nil {
				return err
			}
			x.CancelAtEnd = cancel != 0
			out = append(out, x)
		}
		return rows.Err()
	})
	return out, err
}
