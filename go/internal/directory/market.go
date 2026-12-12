package directory

import (
	"strings"

	"openwises/platform/internal/nodeplace"
)

// market.go — the forum 「节点集市」 feed (forum item A): every node the
// public /network/ list shows, with the same place, seat figure, status
// and plans, keyed by its instance. Public() already drops test nodes and
// banned sharers' nodes; full and off-sale real nodes stay (iron rule,
// Kris 11-22). The hostname never leaves this package: a MarketNode has
// no domain.

// Market statuses (forum card v1).
const (
	MarketOnline  = "online"
	MarketOffline = "offline"
	MarketFull    = "full"
	MarketPaused  = "paused"
)

// MarketNode is one listed node as the forum card shows it.
type MarketNode struct {
	InstanceID string
	NodeNo     int64
	// Place is the -18 place (nodeplace): Label gives 「VN 河内 #3」.
	Place nodeplace.Place
	// Path is the centre node page, /n/<no>-<slug>.
	Path     string
	Status   string
	JoinedAt int64
	// Seat figure (SeatFigure): Known false = no inventory reported.
	SeatsKnown                     bool
	SeatsUsed, SeatsCap, SeatsOpen int64
	// Offers are the enabled plans in display order, online nodes only
	// (an offline node's last price list is never advertised).
	Offers []HomeOffer
}

// MarketNodes lists the nodes of the public list that have a node number
// and a linked instance, in list order.
func (d *Directory) MarketNodes() ([]MarketNode, error) {
	rows, err := d.Public()
	if err != nil {
		return nil, err
	}
	live := d.Liveness()
	d.applySeatsLeft(rows)
	d.numberRows(rows)
	offers := d.OffersByDomain()
	linked := d.InstanceByDomain()
	var out []MarketNode
	for _, row := range rows {
		lv := live[row.Domain]
		if d.HideNeverOnline && lv.LastSeen <= 0 {
			continue
		}
		iid := linked[strings.ToLower(row.Domain)]
		if iid == "" || row.NodeNo <= 0 {
			continue
		}
		out = append(out, marketNode(row, iid, lv, offers[row.Domain]))
	}
	return out, nil
}

func marketNode(row SiteRow, iid string, lv NodeLive, offers []HomeOffer) MarketNode {
	n := MarketNode{InstanceID: iid, NodeNo: row.NodeNo, Place: RowPlace(row), Path: RowPath(row), JoinedAt: row.JoinedAt}
	free, open, used, capacity, useKnown := SeatFigure(row)
	total, _, _ := EffectiveSeats(row)
	_, has := SeatsLeftOf(row)
	switch {
	case useKnown:
		n.SeatsKnown, n.SeatsUsed, n.SeatsCap = true, used, capacity
	case has:
		if free > total {
			total = free
		}
		n.SeatsKnown, n.SeatsUsed, n.SeatsCap = true, total-free, total
	}
	n.SeatsOpen = free
	switch {
	case !lv.Online:
		n.Status = MarketOffline
	case row.NoSale:
		n.Status = MarketPaused
	case !open && n.SeatsKnown:
		n.Status = MarketFull
	default:
		n.Status = MarketOnline
	}
	if lv.Online {
		n.Offers = append(n.Offers, offers...)
	}
	return n
}
