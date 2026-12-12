package directory

import "strings"

// PublicCard is the compact /network card of one listed node (the same
// cardHTML the list renders: -18 label, no hostname, no plan rows or buy
// button). found is false when the directory does not list host. The
// sold-out buy page shows it (portal seat_soldout.go).
func (d *Directory) PublicCard(lang, host, csrf string, liked map[string]bool) (card string, found bool, err error) {
	en := lang == "en"
	host = strings.ToLower(strings.TrimSpace(host))
	rows, err := d.Public()
	if err != nil {
		return "", false, err
	}
	d.applySeatsLeft(rows)
	var row SiteRow
	for _, x := range rows {
		if strings.ToLower(x.Domain) == host {
			row, found = x, true
			break
		}
	}
	if !found {
		return "", false, nil
	}
	one := []SiteRow{row}
	d.numberRows(one)
	row.NodeNo = one[0].NodeNo
	stats, err := d.Stats()
	if err != nil {
		return "", false, err
	}
	live := d.Liveness()[row.Domain]
	counts := placeCounts(rows)
	return `<div class="node-grid">` + cardHTML(row, live.statusPill(en), "", stats, csrf, liked, nil, "", "", en, false, live, false,
		counts[[2]string{row.Country, strings.TrimSpace(row.City)}]) + `</div>`, true, nil
}
