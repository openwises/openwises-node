package seatcheckout

// Admin 「手动分配席位」 redesign (Kris 2026-11-21): node picker facts,
// account lookup, and the filtered / counted seat list.

import (
	"context"
	"database/sql"
	"sort"
	"strings"

	"openwises/platform/internal/nodeconfig"
)

// ManualPickNode is a ManualNode with what the picker shows: online dot,
// seats used / cap, plan count and whether a seat can be assigned now.
type ManualPickNode struct {
	ManualNode
	CityEn         string
	Online         bool
	Used, Cap      int64
	Limited        bool
	Plans          int
	Free           bool
	Test           bool
	UnusableReason string // "no_plans" | "full" | ""
}

// ManualPickNodes lists assignable nodes with their picker facts.
func (s *Service) ManualPickNodes() ([]ManualPickNode, error) {
	nodes, err := s.ManualNodes("")
	if err != nil {
		return nil, err
	}
	now := s.Now()
	out := make([]ManualPickNode, 0, len(nodes))
	for _, n := range nodes {
		p := ManualPickNode{ManualNode: n, Test: n.Country == "" || n.Country == "ZZ", CityEn: s.cityEn(n.Hostname)}
		_ = s.Run(false, func(c *sql.Conn) error {
			ctx := context.Background()
			var seen int64
			if c.QueryRowContext(ctx, `SELECT COALESCE(max(last_issued_at),0) FROM instance_registrations WHERE instance_id=?`, n.InstanceID).Scan(&seen) == nil && seen >= now-15*60 {
				p.Online = true
			}
			return nil
		})
		if !p.Online {
			_ = s.Run(false, func(c *sql.Conn) error {
				var seen int64
				if c.QueryRowContext(context.Background(), `SELECT seen FROM instance_market WHERE instance_id=?`, n.InstanceID).Scan(&seen) == nil && seen >= now-15*60 {
					p.Online = true
				}
				return nil
			})
		}
		_, plans, err := s.ManualPlans(n.InstanceID, "")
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
		out = append(out, p)
	}
	return out, nil
}

// planAvailability fills the seat facts of one manual plan (best effort).
func planAvailability(ctx context.Context, c *sql.Conn, instance string, p *ManualPlan, planID int64, now int64) {
	av, err := nodeconfig.OfferAvailability(ctx, c, instance, nodeconfig.Offer{PlanID: planID, Name: p.Name, Category: p.AICategory, Seats: p.Seats}, now)
	if err != nil {
		return
	}
	p.Limited, p.Remaining, p.Max, p.Sold = av.Limited, av.Remaining, av.Max, av.Sold+av.Held
}

// ManualLookup is the 「用户」 step's live check of an e-mail address.
type ManualLookup struct {
	State string // "ok" | "unverified" | "disabled" | "none" | "invalid"
	Name  string
}

// LookupManualAccount reports whether email can receive a manual seat.
func (s *Service) LookupManualAccount(email string) ManualLookup {
	email = strings.ToLower(strings.TrimSpace(email))
	if email == "" || len(email) > 254 || !strings.Contains(email, "@") {
		return ManualLookup{State: "invalid"}
	}
	out := ManualLookup{State: "none"}
	_ = s.Run(false, func(c *sql.Conn) error {
		ctx := context.Background()
		var id, role string
		var verified, disabled int64
		if c.QueryRowContext(ctx, `SELECT id,role,verified,disabled FROM accounts WHERE lower(email)=?`, email).Scan(&id, &role, &verified, &disabled) != nil {
			return nil
		}
		switch {
		case disabled != 0:
			out.State = "disabled"
		case verified == 0:
			out.State = "unverified"
		default:
			out.State = "ok"
		}
		return nil
	})
	if out.State != "none" && out.State != "invalid" {
		_ = s.Run(false, func(c *sql.Conn) error {
			_ = c.QueryRowContext(context.Background(), `SELECT p.display_name FROM profiles p JOIN accounts a ON a.id=p.uid WHERE lower(a.email)=?`, email).Scan(&out.Name)
			return nil
		})
	}
	return out
}

// Manual seat list states (the status tabs).
const (
	ManualStateActive     = "active"
	ManualStateActivating = "activating"
	ManualStateSoon       = "soon" // ends within 7 days
	ManualStateEnded      = "ended"
	ManualStateRevoked    = "revoked"
	ManualStateScheduled  = "scheduled"
)

// ManualSeatState is the tab a manual seat belongs to.
func ManualSeatState(m ManualSeat, now int64) string {
	switch {
	case m.Status == "revoked":
		return ManualStateRevoked
	case m.End <= now:
		return ManualStateEnded
	case m.Start > now:
		return ManualStateScheduled
	case !m.Delivered:
		return ManualStateActivating
	case m.End-now <= 7*86400:
		return ManualStateSoon
	}
	return ManualStateActive
}

// ManualTestData reports whether a row is test data (hidden by default):
// smoke-* and .invalid accounts, test or E2E plans, nodes without a region.
func ManualTestData(email, plan, country string) bool {
	e := strings.ToLower(email)
	p := strings.ToLower(plan)
	return strings.HasPrefix(e, "smoke-") || strings.HasSuffix(e, ".invalid") ||
		strings.Contains(p, "测试") || strings.Contains(p, "test") || strings.Contains(p, "e2e") || country == "ZZ"
}

// ManualListItem is one row of the admin list with its display facts.
type ManualListItem struct {
	ManualSeat
	Place      ManualPlace
	State      string
	ActorEmail string
	Name       string
	Test       bool
}

// ManualListQuery filters the admin list.
type ManualListQuery struct {
	Status string // "" = all, or a ManualState*
	Q      string
	Test   bool // include test data
	Offset int
}

// ManualListPageSize is the admin list page size.
const ManualListPageSize = 50

// ManualAdminList returns the filtered page, the per-tab counts (over the
// rows the test-data toggle allows) and whether more rows follow.
func (s *Service) ManualAdminList(q ManualListQuery) ([]ManualListItem, map[string]int, bool, error) {
	all, err := s.ManualSeatsPage("", "", 0, 500)
	if err != nil {
		return nil, nil, false, err
	}
	now := s.Now()
	ids := make([]string, 0, len(all))
	for _, x := range all {
		ids = append(ids, x.InstanceID)
	}
	places := s.ManualPlaces(ids)
	counts := map[string]int{}
	needle := strings.ToLower(strings.TrimSpace(q.Q))
	var rows []ManualListItem
	for _, x := range all {
		it := ManualListItem{ManualSeat: x, Place: places[x.InstanceID], State: ManualSeatState(x, now)}
		it.Test = ManualTestData(x.Email, x.PlanName, it.Place.Country)
		if it.Test && !q.Test {
			continue
		}
		if needle != "" && !strings.Contains(strings.ToLower(strings.Join([]string{x.Email, x.PlanName, x.Note, it.Place.Hostname, it.Place.City, it.Place.Country, x.InstanceID}, " ")), needle) {
			continue
		}
		counts[""]++
		counts[it.State]++
		if it.State == ManualStateSoon {
			// Ending within 7 days is still active: 有效 counts it and
			// 7天内到期 is a subset.
			counts[ManualStateActive]++
		}
		if q.Status != "" && q.Status != it.State && !(q.Status == ManualStateActive && it.State == ManualStateSoon) {
			continue
		}
		rows = append(rows, it)
	}
	// Expiring soonest first; ended and revoked rows last, newest first.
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
	if q.Offset < 0 {
		q.Offset = 0
	}
	if q.Offset > len(rows) {
		q.Offset = len(rows)
	}
	end := min(q.Offset+ManualListPageSize, len(rows))
	page := rows[q.Offset:end]
	for i := range page {
		page[i].ActorEmail = s.ManualActorEmail(page[i].Actor)
		page[i].Name = s.LookupManualAccount(page[i].Email).Name
	}
	return page, counts, end < len(rows), nil
}
