package nodeplace

// migrate.go — the -18 migration of listings stored before the city list:
// every node whose listing row (country + city texts) names a city of the
// list gets that city id (node_locations, actor "migration:-18"); nothing
// else is touched and nothing is guessed. Rows that name no city are
// reported (Report; admin op nodeadmin.location_report) for an owner or
// administrator to pick a city. Idempotent: a node that has a city id
// keeps it.

import (
	"context"
	"sort"
)

// Mismatch is a node whose stored listing names no city of the list.
type Mismatch struct {
	InstanceID, Country, City, CityEn string
}

// MigrationActor marks ids written by the migration.
const MigrationActor = "migration:-18"

type listing struct{ iid, country, city, cityEn string }

func listings(ctx context.Context, q Querier) []listing {
	var out []listing
	seen := map[string]bool{}
	for _, query := range []string{
		`SELECT l.instance_id,COALESCE(p.country,''),COALESCE(p.city,''),COALESCE(p.city_en,'') FROM instance_directory_links l JOIN partner_sites p ON p.id=l.site_id ORDER BY l.instance_id`,
		`SELECT d.instance_id,COALESCE(p.country,''),COALESCE(p.city,''),COALESCE(p.city_en,'') FROM instance_connector_delivery d JOIN partner_sites p ON lower(p.domain)=lower(d.hostname) ORDER BY d.instance_id`,
	} {
		rows, err := q.QueryContext(ctx, query)
		if err != nil {
			continue
		}
		for rows.Next() {
			var x listing
			if rows.Scan(&x.iid, &x.country, &x.city, &x.cityEn) == nil && !seen[x.iid] {
				seen[x.iid] = true
				out = append(out, x)
			}
		}
		rows.Close()
	}
	return out
}

// MigrateListings stores the city id of every listing that names one and
// returns how many it stored and the listings that name none (a listing
// without any location is neither).
func MigrateListings(ctx context.Context, db HintDB, now int64) (stored int, mismatched []Mismatch, err error) {
	if _, err := db.ExecContext(ctx, Schema[0]); err != nil {
		return 0, nil, err
	}
	have := StoredCities(ctx, db)
	for _, x := range listings(ctx, db) {
		if _, ok := have[x.iid]; ok {
			continue
		}
		p := FromListing(x.country, x.city, x.cityEn)
		switch {
		case p.CityID != "":
			if _, err := db.ExecContext(ctx, `INSERT INTO node_locations(instance_id,city_id,actor,updated) VALUES(?,?,?,?) ON CONFLICT(instance_id) DO NOTHING`, x.iid, p.CityID, MigrationActor, now); err != nil {
				return stored, mismatched, err
			}
			stored++
		case p.Set():
			mismatched = append(mismatched, Mismatch{x.iid, x.country, x.city, x.cityEn})
		}
	}
	return stored, mismatched, nil
}

// Report lists the nodes whose listing names no city of the list and have
// no city id (read-only).
func Report(ctx context.Context, q Querier) []Mismatch {
	have := StoredCities(ctx, q)
	var out []Mismatch
	for _, x := range listings(ctx, q) {
		if _, ok := have[x.iid]; ok {
			continue
		}
		if p := FromListing(x.country, x.city, x.cityEn); p.CityID == "" && p.Set() {
			out = append(out, Mismatch{x.iid, x.country, x.city, x.cityEn})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].InstanceID < out[j].InstanceID })
	return out
}
