package directory

import (
	"sort"
	"strconv"
	"strings"

	"openwises/platform/internal/instanceoffers"
)

// offers.go — public seat plans per node (issue #8). Each instance
// reports the plans its landing page shows (instanceoffers, POST
// /instance/v1/offers); the latest snapshot is matched to its
// directory row the same way Liveness matches heartbeats
// (instance_directory_links, else SiteIDFor). Only enabled plans of
// ONLINE nodes are shown: an offline node's last report is kept but
// never displayed, so a stale price list cannot advertise a node that
// is not serving.

// HomeOffer is one plan as the homepage consumes it (the
// homepage.js sharerOfferLine / formatPrice contract: aiCategory,
// seats, priceCents in minor units, currency, period month|year).
type HomeOffer struct {
	ID         int64  `json:"id"`
	PlanID     int64  `json:"planId"`
	Name       string `json:"name"`
	NameZh     string `json:"nameZh"`
	NameEn     string `json:"nameEn"`
	AICategory string `json:"aiCategory"`
	Seats      int64  `json:"seats"`
	PriceCents int64  `json:"priceCents"`
	Currency   string `json:"currency"`
	Period     string `json:"period"`
}

func homeOffer(o instanceoffers.Offer) HomeOffer {
	cat := strings.TrimSpace(o.AICategory)
	if cat == "" {
		cat = "AI"
	}
	zh, en := o.NameZh, o.NameEn
	if zh == "" {
		zh = o.Name
	}
	if en == "" {
		en = o.Name
	}
	return HomeOffer{
		ID: o.ID, PlanID: o.PlanID, Name: o.Name, NameZh: zh, NameEn: en,
		AICategory: cat, Seats: o.Seats, PriceCents: o.PriceMinor,
		Currency: o.Currency, Period: o.Period,
	}
}

// SortOffers orders plans by seat count, then price, then id (the
// instance landing order).
func SortOffers(offers []HomeOffer) {
	sort.SliceStable(offers, func(i, j int) bool {
		a, b := offers[i], offers[j]
		if a.Seats != b.Seats {
			return a.Seats < b.Seats
		}
		if a.PriceCents != b.PriceCents {
			return a.PriceCents < b.PriceCents
		}
		return a.ID < b.ID
	})
}

// StartingOffer is the plan a "from" line quotes: among the plans in
// the same currency and period as the first plan in display order,
// the lowest price (ties: fewer seats, then lower id). Prices in
// different currencies or periods are never compared.
func StartingOffer(offers []HomeOffer) *HomeOffer {
	if len(offers) == 0 {
		return nil
	}
	best := offers[0]
	for _, o := range offers[1:] {
		if o.Currency != best.Currency || o.Period != best.Period {
			continue
		}
		if o.PriceCents < best.PriceCents || (o.PriceCents == best.PriceCents && o.Seats < best.Seats) {
			best = o
		}
	}
	return &best
}

// OffersByDomain maps domain -> the enabled reported plans in display
// order. Callers apply the online rule.
func (d *Directory) OffersByDomain() map[string][]HomeOffer {
	out, _ := d.offersByDomain()
	return out
}

// offersByDomain is OffersByDomain plus the instance whose snapshot
// each domain shows.
func (d *Directory) offersByDomain() (map[string][]HomeOffer, map[string]string) {
	out := map[string][]HomeOffer{}
	owners := map[string]string{}
	db := d.a.DB()
	snaps := instanceoffers.LoadAll(db)
	if len(snaps) == 0 {
		return out, owners
	}
	links := map[string]string{}
	if rows, err := db.Query(`SELECT instance_id, site_id FROM instance_directory_links`); err == nil {
		for rows.Next() {
			var iid, sid string
			if rows.Scan(&iid, &sid) == nil {
				links[iid] = sid
			}
		}
		rows.Close()
	}
	domains := map[string]string{}
	if rows, err := db.Query(`SELECT id, domain FROM partner_sites`); err == nil {
		for rows.Next() {
			var id, domain string
			if rows.Scan(&id, &domain) == nil {
				domains[id] = domain
			}
		}
		rows.Close()
	}
	reportedAt := map[string]int64{}
	for iid, snap := range snaps {
		var list []HomeOffer
		for _, o := range snap.Offers {
			if o.Enabled {
				list = append(list, homeOffer(o))
			}
		}
		SortOffers(list)
		for _, sid := range []string{links[iid], SiteIDFor(iid)} {
			domain, ok := domains[sid]
			if sid == "" || !ok {
				continue
			}
			// Two instances on one row: the newer report wins.
			if prev, seen := reportedAt[domain]; seen && prev >= snap.ReportedAt {
				continue
			}
			reportedAt[domain] = snap.ReportedAt
			if len(list) == 0 {
				delete(out, domain)
				delete(owners, domain)
			} else {
				out[domain] = list
				owners[domain] = iid
			}
		}
	}
	return out, owners
}

// MarketOffers is the main-site buy state of the cards (central
// marketplace phase 1): domain -> the instance whose plans the card
// shows, only when that instance announced main-site selling within the
// online window (seatcheckout instance_market). Callers still apply the
// online rule.
func (d *Directory) MarketOffers() (map[string][]HomeOffer, map[string]string) {
	offers, owners := d.offersByDomain()
	market := map[string]string{}
	fresh := map[string]bool{}
	now := d.a.Now()
	if rows, err := d.a.DB().Query(`SELECT instance_id, seen FROM instance_market`); err == nil {
		for rows.Next() {
			var iid string
			var seen int64
			if rows.Scan(&iid, &seen) == nil && now-seen <= NodeOnlineWindow {
				fresh[iid] = true
			}
		}
		rows.Close()
	}
	for domain, iid := range owners {
		if fresh[iid] {
			market[domain] = iid
		}
	}
	return offers, market
}

// FormatPrice ports homepage.js formatPrice: a symbol for the common
// currencies, two decimals, whole units for zero-decimal currencies.
func FormatPrice(minor int64, currency string) string {
	code := strings.ToUpper(currency)
	var amount string
	switch code {
	case "JPY", "KRW", "VND":
		amount = strconv.FormatInt(minor, 10)
	default:
		neg := ""
		if minor < 0 {
			neg, minor = "-", -minor
		}
		frac := strconv.FormatInt(minor%100, 10)
		if len(frac) < 2 {
			frac = "0" + frac
		}
		amount = neg + strconv.FormatInt(minor/100, 10) + "." + frac
	}
	symbols := map[string]string{"USD": "$", "EUR": "€", "GBP": "£", "CNY": "¥", "JPY": "¥", "HKD": "HK$",
		"AUD": "A$", "CAD": "C$", "SGD": "S$", "TWD": "NT$"}
	if sym, ok := symbols[code]; ok {
		return sym + amount
	}
	if code != "" {
		return code + " " + amount
	}
	return amount
}

// SeatDomains is the listed nodes (lower-case domains) where customerID
// holds a live seat (paid or assigned, not revoked, period not over).
// The homepage and the node page show 「进入」 for these.
func (d *Directory) SeatDomains(customerID string) map[string]bool {
	out := map[string]bool{}
	if customerID == "" {
		return out
	}
	db := d.a.DB()
	rows, err := db.Query(`SELECT DISTINCT s.instance_id FROM seat_subscriptions s JOIN market_buyers mb ON mb.buyer_ref=s.buyer_ref
WHERE mb.customer_id=? AND s.revoked_at=0 AND s.status IN ('active','past_due','trialing') AND s.period_end>?`, customerID, d.a.Now())
	if err != nil {
		return out
	}
	mine := map[string]bool{}
	for rows.Next() {
		var iid string
		if rows.Scan(&iid) == nil {
			mine[iid] = true
		}
	}
	rows.Close()
	if len(mine) == 0 {
		return out
	}
	_, owners := d.offersByDomain()
	for domain, iid := range owners {
		if mine[iid] {
			out[strings.ToLower(domain)] = true
		}
	}
	// The node's public hostname (connector delivery) and its directory
	// link name the same listing when no offer snapshot exists yet.
	for iid := range mine {
		var host string
		if db.QueryRow(`SELECT hostname FROM instance_connector_delivery WHERE instance_id=?`, iid).Scan(&host) == nil && host != "" {
			out[strings.ToLower(host)] = true
		}
		var domain string
		if db.QueryRow(`SELECT p.domain FROM instance_directory_links l JOIN partner_sites p ON p.id=l.site_id WHERE l.instance_id=?`, iid).Scan(&domain) == nil && domain != "" {
			out[strings.ToLower(domain)] = true
		}
	}
	return out
}
