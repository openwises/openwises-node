package instanceweb

import (
	"context"
	"strconv"
	"strings"

	"openwises/platform/internal/upstreamseats"
)

// Seat cap (owner 2026-11-11): the platform and the main site never sell
// more member seats than the node's Claude / Codex subscription accounts
// carry (Q38, upstreamseats). The public offers snapshot reports an offer
// as sold out (enabled false: the centre lists and sells only enabled
// offers, and this instance's own platform buy button disappears with it)
// once the free seats are fewer than the offer's seats.
//
// Free seats are known only when the production gateway is wired and its
// account list reads and lists at least one Claude / Codex sign-in. A node
// selling API-key upstreams (no subscription accounts) has no seat cap; an
// unreadable account list leaves the offers as they are (logged), so a
// gateway hiccup never empties the shop.

// seatsUsed is the number of active users, as /admin/upstreams counts.
func (a *App) seatsUsed(ctx context.Context) int64 {
	var used int64
	if row, err := a.Store.Row(ctx, "SELECT COUNT(*) AS n FROM users WHERE status='active'"); err == nil && row != nil {
		used, _ = row["n"].(int64)
	}
	return used
}

// availableSeats is cap - used (never below 0); known=false when there is
// no seat cap to apply.
func (a *App) availableSeats(ctx context.Context) (avail int64, known bool) {
	src := gwaSeats(a)
	if src == nil {
		return 0, false
	}
	accts, err := src.accounts(ctx, false)
	if err != nil {
		a.logf("instance: seat cap: gateway accounts unreadable: %v", err)
		return 0, false
	}
	if len(accts) == 0 {
		return 0, false
	}
	stored, _ := a.Store.kvValue(ctx, upstreamseats.DeclaredKey)
	rep := upstreamseats.Compute(accts, upstreamseats.ParseDeclared(stored), a.seatsUsed(ctx))
	if avail = rep.Cap - rep.Used; avail < 0 {
		avail = 0
	}
	return avail, true
}

// applySeatCap marks enabled offers that need more seats than are free
// as sold out (Enabled false + SoldOut: off sale for new buyers only).
func applySeatCap(offers []PublicOffer, avail int64) {
	for i := range offers {
		if offers[i].Seats > avail && offers[i].Enabled {
			offers[i].Enabled, offers[i].SoldOut = false, true
		}
	}
}

// PublicSeats is the seat report sent with the public offers (centre
// instanceoffers seats): Used active users, Cap the seats the upstream
// accounts carry (0 = not known), Plans the node-local active users of
// each main-site plan (node plan id -> users; seats bought on the main
// site or through the platform checkout are counted there, not here).
// Counts only, no user data.
type PublicSeats struct {
	Used     int64            `json:"used"`
	Cap      int64            `json:"cap"`
	Verified bool             `json:"verified"`
	Plans    map[string]int64 `json:"plans"`
	// ClaudeMax is the signed-in Claude Max and Ultra accounts (sent when
	// the gateway accounts were read); ClaudeUltra how many of them are
	// Ultra. The centre allows 4 Claude seats per Max and 8 per Ultra.
	ClaudeMax   *int64 `json:"claude_max,omitempty"`
	ClaudeUltra *int64 `json:"claude_ultra,omitempty"`
}

// seatReport builds the seat report.
func (a *App) seatReport(ctx context.Context) *PublicSeats {
	out := &PublicSeats{Used: a.seatsUsed(ctx), Plans: map[string]int64{}}
	if src := gwaSeats(a); src != nil {
		if accts, err := src.accounts(ctx, false); err == nil && len(accts) > 0 {
			stored, _ := a.Store.kvValue(ctx, upstreamseats.DeclaredKey)
			rep := upstreamseats.Compute(accts, upstreamseats.ParseDeclared(stored), out.Used)
			out.Cap, out.Verified = rep.Cap, rep.Verified
			n, u := int64(0), int64(0)
			for _, c := range rep.Accounts {
				if c.Agent != "claude" || c.Source == upstreamseats.SourceLapsed {
					continue
				}
				switch {
				case c.Tier == "claude-ultra" || c.Tier == "claude-max-20x":
					n++
					u++
				case strings.HasPrefix(c.Tier, "claude-max"):
					n++
				}
			}
			out.ClaudeMax = &n
			if u > 0 {
				out.ClaudeUltra = &u
			}
		}
	}
	for id := range a.nodeManagedPlans(ctx) {
		if len(out.Plans) == publicOffersMax {
			break
		}
		out.Plans[strconv.FormatInt(id, 10)] = a.localPlanUsers(ctx, id)
	}
	return out
}

// localPlanUsers counts the active users of plan id who bought on the
// node itself (not a main-site seat, not a platform-checkout seat).
func (a *App) localPlanUsers(ctx context.Context, id int64) int64 {
	q := "SELECT COUNT(*) AS n FROM users WHERE status='active' AND plan_id=?" +
		" AND id NOT IN (SELECT user_id FROM payment_subscriptions WHERE customer_id='platform')"
	row, err := a.Store.Row(ctx, q+" AND id NOT IN (SELECT user_id FROM market_seats)", id)
	if err != nil { // no market_seats table yet: no main-site seats
		row, err = a.Store.Row(ctx, q, id)
	}
	if err != nil || row == nil {
		return 0
	}
	n, _ := row["n"].(int64)
	return n
}
