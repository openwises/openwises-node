package directory

// card_order.go — the /network/ compact-card order and card chip as data
// (-15n): Render and the Desktop node list (GET /api/desktop/v1/nodes)
// share these, so the app lists nodes exactly as the site does.

import (
	"sort"
	"strings"
)

// countryGroup is one country section of the paged list, members in
// card order.
type countryGroup struct {
	code string
	rows []SiteRow
}

// countryGroups orders located rows the way the /network/ list does:
// countries by continent tab order (Continents), "ZZ" last inside its
// continent, then by country name in the page language (casefold), then
// by code; inside a country, cities by node count (most first) then by
// the stored city name (casefold); inside a city, by domain.
func countryGroups(shown []SiteRow, en bool) []countryGroup {
	byCountry := map[string][]SiteRow{}
	var codes []string
	for _, row := range shown {
		if _, ok := byCountry[row.Country]; !ok {
			codes = append(codes, row.Country)
		}
		byCountry[row.Country] = append(byCountry[row.Country], row)
	}
	contIndex := map[string]int{}
	for i, c := range Continents {
		contIndex[c.Key] = i
	}
	sort.SliceStable(codes, func(i, j int) bool {
		a, b := codes[i], codes[j]
		if ca, cb := contIndex[contOf(a)], contIndex[contOf(b)]; ca != cb {
			return ca < cb
		}
		if (a == "ZZ") != (b == "ZZ") {
			return b == "ZZ"
		}
		if casefold(nameOf(a, en)) != casefold(nameOf(b, en)) {
			return casefold(nameOf(a, en)) < casefold(nameOf(b, en))
		}
		return a < b
	})
	out := make([]countryGroup, 0, len(codes))
	for _, code := range codes {
		byCity := map[string][]SiteRow{}
		var cityOrder []string
		for _, r := range byCountry[code] {
			cn := strings.TrimSpace(r.City)
			if _, ok := byCity[cn]; !ok {
				cityOrder = append(cityOrder, cn)
			}
			byCity[cn] = append(byCity[cn], r)
		}
		sort.SliceStable(cityOrder, func(i, j int) bool {
			a, b := cityOrder[i], cityOrder[j]
			if len(byCity[a]) != len(byCity[b]) {
				return len(byCity[a]) > len(byCity[b])
			}
			return casefold(a) < casefold(b)
		})
		g := countryGroup{code: code}
		for _, cn := range cityOrder {
			members := append([]SiteRow{}, byCity[cn]...)
			sort.SliceStable(members, func(i, j int) bool { return members[i].Domain < members[j].Domain })
			g.rows = append(g.rows, members...)
		}
		out = append(out, g)
	}
	return out
}

// sortUnlocated is the 「位置未设置」 group order: by domain.
func sortUnlocated(rows []SiteRow) {
	sort.SliceStable(rows, func(i, j int) bool { return rows[i].Domain < rows[j].Domain })
}

// CardOrder returns rows in the 「全部」 card order of /network/: the
// located nodes as countryGroups orders them, then the unlocated nodes
// (Unlocated: no country, no city) by domain. en picks the language the
// country names sort in (every language but zh sorts by English names,
// as its page is rendered in English).
func CardOrder(rows []SiteRow, en bool) []SiteRow {
	var located, unlocated []SiteRow
	for _, x := range rows {
		if Unlocated(x.Country, x.City) {
			unlocated = append(unlocated, x)
			continue
		}
		located = append(located, x)
	}
	out := make([]SiteRow, 0, len(rows))
	for _, g := range countryGroups(located, en) {
		out = append(out, g.rows...)
	}
	sortUnlocated(unlocated)
	return append(out, unlocated...)
}

// Card status words (the card chip as data).
const (
	CardOnline  = "online"
	CardFull    = "full"
	CardOffline = "offline"
)

// CardStatus is the card's chip as one word, exactly as /network/ shows
// it: "offline" when the node has no live heartbeat (greyed card, 离线 /
// 从未上线), "full" when it is online but its seat line says 暂无空席,
// else "online". row must come from Listed (seats left applied).
func CardStatus(row SiteRow, lv NodeLive) string {
	if !lv.Online {
		return CardOffline
	}
	if strings.Contains(seatSpan(row, false), `class="node-seats full"`) {
		return CardFull
	}
	return CardOnline
}

// CardContinent is the continent key of a card ("ZZ" when the location
// is not set).
func CardContinent(row SiteRow) string {
	if Unlocated(row.Country, row.City) {
		return "ZZ"
	}
	if c := contOf(row.Country); c != "" {
		return c
	}
	return "ZZ"
}

// Listed returns the public rows the way Render sees them before its
// filters: seats left applied (zero while offline) and node numbers set,
// plus the heartbeat liveness. Never-online nodes are not removed here.
func (d *Directory) Listed() ([]SiteRow, map[string]NodeLive, error) {
	rows, err := d.Public()
	if err != nil {
		return nil, nil, err
	}
	d.applySeatsLeft(rows)
	d.numberRows(rows)
	return rows, d.Liveness(), nil
}
