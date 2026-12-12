package directory

import (
	"sort"
	"strings"

	"openwises/platform/internal/nodepath"
)

// home.go — the public homepage's live directory summary. The
// homepage (website/index.html, a static page) fetches this data
// from /network/home.json and renders its counters, node board and
// sharer index from it. Every value comes from the same store the
// /network/ directory renders from — Public() rows, the signals
// evidence behind StatusOf, and the seat inventory behind
// seatSpan — so no figure on the homepage is maintained separately
// from the directory itself.

// EffectiveSeats ports the seat math card_html and seatSpan share:
// the effective total is the listed total floored by the plan cap
// when one is on record, but never below the used count, so a cap
// shrink cannot display negative availability for seats already
// sold. has reports whether a total was set at all.
func EffectiveSeats(row SiteRow) (total, remaining int64, has bool) {
	if row.SeatsTotal <= 0 {
		return 0, 0, false
	}
	total = row.SeatsTotal
	if row.SeatsCap > 0 {
		effective := row.SeatsCap
		if row.SeatsUsed > effective {
			effective = row.SeatsUsed
		}
		if effective < total {
			total = effective
		}
	}
	remaining = total - row.SeatsUsed
	if remaining < 0 {
		remaining = 0
	}
	return total, remaining, true
}

// HomeNode is one publicly listed node as the homepage consumes
// it: display titles in both languages (CardTitle semantics,
// including the same-city disambiguation suffix), the stable
// animal avatar, the heartbeat state, and the seat
// inventory after EffectiveSeats.
type HomeNode struct {
	// Domain is internal (-15x: never in the public JSON); the page
	// addresses a node by No / Path and probes it through Probe.
	Domain string `json:"-"`
	// No is the node's permanent number, Path its public page
	// (/n/3-hanoi), Probe the centre path the browser latency probe
	// resolves (/n/3/probe); all empty / 0 for a legacy listing without a
	// number.
	No      int64  `json:"no"`
	Path    string `json:"path"`
	Probe   string `json:"probe"`
	TitleZh string `json:"titleZh"`
	TitleEn string `json:"titleEn"`
	CityZh  string `json:"cityZh"`
	CityEn  string `json:"cityEn"`
	Avatar  string `json:"avatar"`
	// Country is the two-letter code for the country badge (the page
	// shows no avatar or flag emoji).
	Country        string `json:"country"`
	State          string `json:"state"`
	Plan           string `json:"plan"`
	SeatsHas       bool   `json:"seatsHas"`
	SeatsTotal     int64  `json:"seatsTotal"`
	SeatsRemaining int64  `json:"seatsRemaining"`
	SeatsOpen      bool   `json:"seatsOpen"`
	// SeatsUsed / SeatsUsedKnown: 「已用 U / 共 C 席」 (SeatsTotal = C).
	SeatsUsed      int64 `json:"seatsUsed"`
	SeatsUsedKnown bool  `json:"seatsUsedKnown"`
	// Heartbeat state (owner 2026-11-11): online within 15 minutes of the
	// instance's last heartbeat; lastSeen is the unix time of that
	// heartbeat (0 = never online), lastSeenDate its UTC day.
	Online       bool   `json:"online"`
	LastSeen     int64  `json:"lastSeen"`
	LastSeenDate string `json:"lastSeenDate"`
	// Public seat plans (issue #8): the enabled plans the instance
	// reported, only while the node is online ([] otherwise); starting
	// is the plan the "from" line quotes (null without plans).
	Offers   []HomeOffer `json:"offers"`
	Starting *HomeOffer  `json:"starting"`
}

// HomeGroup is one continent-country section of the homepage
// board, in the directory's continent display order.
type HomeGroup struct {
	Continent   string     `json:"continent"`
	ContinentZh string     `json:"continentZh"`
	ContinentEn string     `json:"continentEn"`
	Country     string     `json:"country"`
	CountryZh   string     `json:"countryZh"`
	CountryEn   string     `json:"countryEn"`
	Nodes       []HomeNode `json:"nodes"`
}

// HomeSummary is the whole homepage payload: the masthead
// counters, the grouped board, and the sharer index pool (public
// nodes carrying a plan, in directory order; the page samples
// from it at render time).
type HomeSummary struct {
	Online    int         `json:"online"`
	Countries int         `json:"countries"`
	Cities    int         `json:"cities"`
	SeatsOpen int64       `json:"seatsOpen"`
	Groups    []HomeGroup `json:"groups"`
	Sharers   []HomeNode  `json:"sharers"`
	// SharersEmpty is true when the sharer index has no entry; the
	// homepage hides section 04 then.
	SharersEmpty bool `json:"sharersEmpty"`
	// AnyOffers is true when at least one sharer carries plans; the
	// homepage speaks of prices only then.
	AnyOffers bool `json:"anyOffers"`
	// Mine is the signed-in visitor's nodes with a live seat (node
	// numbers, -15x: never hosts); absent for anonymous visitors.
	Mine []int64 `json:"mine,omitempty"`
	// Board is the 「节点实况」 widget: continent tabs (-15w).
	Board HomeBoard `json:"board"`
}

// homeCityLabel mirrors card_html's city label: the listed city
// (the English city on the English face), or the country name
// when no city was set.
func homeCityLabel(row SiteRow, en bool) string {
	city := strings.TrimSpace(row.City)
	if en && strings.TrimSpace(row.CityEn) != "" {
		city = strings.TrimSpace(row.CityEn)
	}
	if city != "" {
		return city
	}
	info := CountryInfoOf(row.Country)
	if en {
		return info.En
	}
	return info.Zh
}

func homeNode(row SiteRow, live NodeLive, counts map[[2]string]int, offers []HomeOffer) HomeNode {
	total, _, _ := EffectiveSeats(row)
	_, has := SeatsLeftOf(row)
	remaining, open, used, capacity, useKnown := SeatFigure(row)
	if useKnown {
		total, has = capacity, true
	} else if remaining > total {
		total = remaining
	}
	enRow := row
	if strings.TrimSpace(row.CityEn) != "" {
		enRow.City = strings.TrimSpace(row.CityEn)
	}
	placeCount := counts[[2]string{row.Country, strings.TrimSpace(row.City)}]
	node := HomeNode{
		Domain:         row.Domain,
		No:             row.NodeNo,
		Path:           RowPath(row),
		Probe:          nodepath.ProbePath(row.NodeNo),
		TitleZh:        numberedTitle(CardTitle(row, false, placeCount), row.NodeNo),
		TitleEn:        numberedTitle(CardTitle(enRow, true, placeCount), row.NodeNo),
		CityZh:         homeCityLabel(row, false),
		CityEn:         homeCityLabel(row, true),
		Avatar:         CardAvatar(row),
		Country:        strings.ToUpper(strings.TrimSpace(row.Country)),
		State:          live.HomeState(),
		Plan:           strings.TrimSpace(row.Plan),
		SeatsHas:       has,
		SeatsTotal:     total,
		SeatsRemaining: remaining,
		SeatsOpen:      open,
		SeatsUsed:      used,
		SeatsUsedKnown: useKnown,
		Online:         live.Online,
		LastSeen:       live.LastSeen,
		LastSeenDate:   live.LastSeenDate(),
		Offers:         []HomeOffer{},
	}
	if live.Online && len(offers) > 0 {
		node.Offers = append(node.Offers, offers...)
		node.Starting = StartingOffer(node.Offers)
	}
	return node
}

// HomeSummary builds the homepage payload from the public
// directory, applying the same public display rule as Render: a
// node whose location was never set (country ZZ and no city) is
// not listed publicly and counts towards nothing.
func (d *Directory) HomeSummary() (HomeSummary, error) {
	out := HomeSummary{Groups: []HomeGroup{}, Sharers: []HomeNode{}, Board: HomeBoard{Tabs: []HomeBoardTab{}}}
	rows, err := d.Public()
	if err != nil {
		return out, err
	}
	located := rows[:0]
	for _, x := range rows {
		if x.Country != "ZZ" || x.City != "" {
			located = append(located, x)
		}
	}
	rows = located
	d.applySeatsLeft(rows)
	d.numberRows(rows)
	counts := placeCounts(rows)
	live := d.Liveness()
	offers := d.OffersByDomain()
	groupIndex := map[string]int{}
	countrySeen := map[string]bool{}
	citySeen := map[[2]string]bool{}
	for _, row := range rows {
		node := homeNode(row, live[row.Domain], counts, offers[row.Domain])
		if node.Online {
			out.Online++
		}
		out.SeatsOpen += node.SeatsRemaining
		if row.Country != "ZZ" && !countrySeen[row.Country] {
			countrySeen[row.Country] = true
			out.Countries++
		}
		if city := strings.TrimSpace(row.City); city != "" {
			k := [2]string{row.Country, city}
			if !citySeen[k] {
				citySeen[k] = true
				out.Cities++
			}
		}
		// Sharer index (owner 2026-11-11): online nodes that publish a
		// plan or a seat inventory (the same seat figures the /network/
		// cards show), or reported public seat plans (issue #8).
		if node.Online && (node.Plan != "" || node.SeatsHas || len(node.Offers) > 0) {
			out.Sharers = append(out.Sharers, node)
			if len(node.Offers) > 0 {
				out.AnyOffers = true
			}
		}
		key := contOf(row.Country) + "|" + row.Country
		i, ok := groupIndex[key]
		if !ok {
			info := CountryInfoOf(row.Country)
			zh, enName, _ := ContinentName(contOf(row.Country))
			out.Groups = append(out.Groups, HomeGroup{
				Continent:   contOf(row.Country),
				ContinentZh: zh,
				ContinentEn: enName,
				Country:     row.Country,
				CountryZh:   info.Zh,
				CountryEn:   info.En,
				Nodes:       []HomeNode{},
			})
			i = len(out.Groups) - 1
			groupIndex[key] = i
		}
		out.Groups[i].Nodes = append(out.Groups[i].Nodes, node)
	}
	// Public() orders by country code, not by continent; restore
	// the directory's continent display order, keeping the
	// country/domain order inside each continent.
	order := map[string]int{}
	for i, c := range Continents {
		order[c.Key] = i
	}
	sort.SliceStable(out.Groups, func(i, j int) bool {
		return order[out.Groups[i].Continent] < order[out.Groups[j].Continent]
	})
	out.SharersEmpty = len(out.Sharers) == 0
	out.Board = homeBoard(rows, live, d.NodeNumbersByDomain(), counts, Placeholders(d.a.DB(), true), offers)
	return out, nil
}
