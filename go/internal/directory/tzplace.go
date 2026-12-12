package directory

// tzplace.go — the place of listing rows (-18 nodeplace). Before -18 a
// row without a location took its node's time zone city (「自动」); since
// -18 (Kris 2026-11-27) a node without a location is 「未设位置」 on every
// public page and the time zone city only prefills the owner's picker
// (MineLocated LocationAuto, the Desktop app's own prefill).

import (
	"context"
	"database/sql"
	"errors"
	"strings"

	"openwises/platform/internal/nodelocale"
	"openwises/platform/internal/nodepath"
	"openwises/platform/internal/nodeplace"
)

// The node path slug (-15x) follows the same place as the cards: the
// stored city of a node without a listing row yet (never the time zone).
func init() {
	nodepath.PlaceHint = func(ctx context.Context, q nodepath.Querier, instanceID string) (string, string, string, bool) {
		c, ok := nodeplace.CityOf(ctx, q, instanceID)
		return c.Country, c.Zh, c.En, ok
	}
}

// ctxRow adapts a context querier to HintQuery.
type ctxRow struct {
	ctx context.Context
	q   nodepath.Querier
}

func (c ctxRow) QueryRow(query string, args ...any) *sql.Row {
	return c.q.QueryRowContext(c.ctx, query, args...)
}

// LocaleHintSchema holds the time zone / locale each node last sent.
var LocaleHintSchema = nodelocale.Schema

// HintQuery is the read surface of LocaleHintPlace.
type HintQuery interface {
	QueryRow(query string, args ...any) *sql.Row
}

// LocaleHintPlace is the provisional location of instanceID from its last
// time zone hint (ok false: none or unknown zone).
func LocaleHintPlace(db HintQuery, instanceID string) (nodelocale.Place, bool) {
	var tz string
	if instanceID == "" || db.QueryRow(`SELECT tz FROM node_locale_hints WHERE instance_id=?`, instanceID).Scan(&tz) != nil {
		return nodelocale.Place{}, false
	}
	p, ok := nodelocale.PlaceForTimezone(tz)
	if !ok {
		return nodelocale.Place{}, false
	}
	if _, listed := Countries[p.Country]; !listed {
		return nodelocale.Place{}, false
	}
	return p, true
}

// Unlocated reports a listing row without a location (country unset /
// ZZ and no city): it is listed under 「位置未设置」.
func Unlocated(country, city string) bool {
	c := strings.ToUpper(strings.TrimSpace(country))
	return (c == "" || c == "ZZ" || c == "XX") && strings.TrimSpace(city) == ""
}

// rowInstances maps each listed domain (lower case) to its node instance:
// the directory links, else the connector hostname.
func (d *Directory) rowInstances() map[string]string {
	linked := d.InstanceByDomain()
	if q, err := d.a.DB().Query(`SELECT lower(hostname),instance_id FROM instance_connector_delivery`); err == nil {
		for q.Next() {
			var h, iid string
			if q.Scan(&h, &iid) == nil {
				if _, ok := linked[h]; !ok {
					linked[h] = iid
				}
			}
		}
		q.Close()
	}
	return linked
}

// applyCanonicalLocation (-18) gives each row its city of the list: the
// node's stored city id (nodeplace node_locations), else the city its
// listing texts name; a legacy text that names no city stays as it is
// (CityID ""). With dropTest, the rows of test nodes are removed.
func (d *Directory) applyCanonicalLocation(rows []SiteRow, dropTest bool) []SiteRow {
	if len(rows) == 0 {
		return rows
	}
	ctx, db := context.Background(), d.a.DB()
	linked := d.rowInstances()
	stored := nodeplace.StoredCities(ctx, db)
	tests := map[string]bool{}
	if dropTest {
		tests = nodeplace.TestNodes(ctx, db)
	}
	kept := rows[:0]
	for _, r := range rows {
		iid := linked[strings.ToLower(r.Domain)]
		if iid != "" && tests[iid] {
			continue
		}
		c, ok := stored[iid]
		if !ok {
			c, ok = nodeplace.Match(r.Country, r.City, r.CityEn)
		}
		if ok {
			r.Country, r.City, r.CityEn, r.CityID = c.Country, c.Zh, c.En, c.ID
		}
		kept = append(kept, r)
	}
	return kept
}

// LocationSuggestion is the city the node's time zone hint names (-18:
// only a prefill of the owner's picker, never saved by itself).
func LocationSuggestion(db HintQuery, instanceID string) (nodeplace.City, bool) {
	p, ok := LocaleHintPlace(db, instanceID)
	if !ok {
		return nodeplace.City{}, false
	}
	return nodeplace.Match(p.Country, p.CityZh, p.CityEn)
}

// MineLocated is Mine with each site's city and, for a site without a
// location, its provisional one (LocationAuto) for the owner's form.
func (d *Directory) removedSiteIDs() map[string]bool {
	out := map[string]bool{}
	rows, err := d.a.DB().Query(`SELECT l.site_id FROM instance_directory_links l
	 JOIN node_removals r ON r.instance_id=l.instance_id`)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var site string
		if rows.Scan(&site) == nil && site != "" {
			out[site] = true
		}
	}
	return out
}

func (d *Directory) MineLocated(owner string) ([]SiteRow, error) {
	removed := d.removedSiteIDs()
	rows, err := d.a.DB().Query(`SELECT id,domain,country,city,city_en,enabled FROM partner_sites WHERE owner=? ORDER BY domain`, owner)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SiteRow
	for rows.Next() {
		var r SiteRow
		if err := rows.Scan(&r.ID, &r.Domain, &r.Country, &r.City, &r.CityEn, &r.Enabled); err != nil {
			return nil, err
		}
		if removed[r.ID] {
			continue
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out = d.applyCanonicalLocation(out, false)
	linked := d.rowInstances()
	db := d.a.DB()
	for i := range out {
		if out[i].CityID == "" && Unlocated(out[i].Country, out[i].City) {
			iid := linked[strings.ToLower(out[i].Domain)]
			// Suggestions only: the form preselects one, nothing is saved.
			// The latency city only where the time zone is ambiguous
			// (latency_suggest.go), else the time zone city.
			if s, ok := LatencySuggestion(db, iid, d.a.Now()); ok {
				out[i].CityID, out[i].LocationAuto, out[i].LocationLatency = s.CityID, true, true
			} else if c, ok := LocationSuggestion(db, iid); ok {
				out[i].CityID, out[i].LocationAuto = c.ID, true
			}
		}
	}
	return out, nil
}

// ErrCityRequired is an owner location that is not a city of the list.
var ErrCityRequired = errors.New("Choose a city from the list.")

// PreferenceCity is Preference with the node's city (-18: a city id of
// the canonical list, no free text): the listing row gets the city's
// country and names, and the linked node stores the id (nodeplace). The
// caller audits it.
func (d *Directory) PreferenceCity(owner, siteID string, enabled bool, cityID string) error {
	c, ok := nodeplace.Lookup(cityID)
	if !ok {
		return ErrCityRequired
	}
	if err := d.Preference(owner, siteID, enabled, c.Country); err != nil {
		return err
	}
	now := d.a.Now()
	if err := d.write(func(tx *sql.Tx) error {
		_, err := tx.Exec(`UPDATE partner_sites SET city=?,city_en=?,updated=? WHERE id=? AND owner=?`, c.Zh, c.En, now, siteID, owner)
		return err
	}); err != nil {
		return err
	}
	var iid string
	db := d.a.DB()
	if db.QueryRow(`SELECT instance_id FROM instance_directory_links WHERE site_id=? AND owner_id=?`, siteID, owner).Scan(&iid) != nil || iid == "" {
		return nil
	}
	_, err := nodeplace.SetCity(context.Background(), db, iid, c.ID, "owner:"+owner, now)
	return err
}
