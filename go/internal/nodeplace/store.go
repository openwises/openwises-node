package nodeplace

// store.go — where a node's city id and its test flag are kept (-18).
//
//	node_locations   instance -> city id (who set it, when). The listing
//	                 row (partner_sites country / city / city_en of the
//	                 node's directory links and its connector hostname) is
//	                 rewritten from the list on every change, so every
//	                 reader of the listing sees the same place.
//	node_test_flags  instance -> 「测试节点」 (who, why, when).
//
// A missing table reads as none (older fixtures and planes).

import (
	"context"
	"database/sql"
	"errors"
	"strings"
)

// Schema is the additive DDL of this package (customer plane).
var Schema = []string{
	`CREATE TABLE IF NOT EXISTS node_locations(instance_id TEXT PRIMARY KEY,city_id TEXT NOT NULL,actor TEXT NOT NULL,updated INTEGER NOT NULL)`,
	`CREATE TABLE IF NOT EXISTS node_test_flags(instance_id TEXT PRIMARY KEY,actor TEXT NOT NULL,reason TEXT NOT NULL,updated INTEGER NOT NULL)`,
	HintSchema,
	LatencySchema,
	LatencyProxiedSchema,
}

// RowQuerier reads one row (*sql.DB, *sql.Tx, *sql.Conn).
type RowQuerier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// Querier reads rows.
type Querier interface {
	RowQuerier
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

// Execer writes.
type Execer interface {
	RowQuerier
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

// ErrUnknownCity is a city id that is not on the list.
var ErrUnknownCity = errors.New("unknown_city")

func missing(err error) bool {
	if err == nil {
		return false
	}
	m := strings.ToLower(err.Error())
	return strings.Contains(m, "no such table") || strings.Contains(m, "no such column") || strings.Contains(m, "does not exist")
}

// CityOf is the city id stored for instanceID (ok false: none).
func CityOf(ctx context.Context, q RowQuerier, instanceID string) (City, bool) {
	var id string
	if instanceID == "" || q.QueryRowContext(ctx, `SELECT city_id FROM node_locations WHERE instance_id=?`, instanceID).Scan(&id) != nil {
		return City{}, false
	}
	return Lookup(id)
}

// PlaceOf is the location of instanceID: its stored city, else its
// listing row (a matching city or the legacy texts), else none.
func PlaceOf(ctx context.Context, q RowQuerier, instanceID string) Place {
	if c, ok := CityOf(ctx, q, instanceID); ok {
		return PlaceOfCity(c)
	}
	var country, city, cityEn string
	if instanceID != "" && q.QueryRowContext(ctx, `SELECT COALESCE(p.country,''),COALESCE(p.city,''),COALESCE(p.city_en,'') FROM instance_directory_links l JOIN partner_sites p ON p.id=l.site_id WHERE l.instance_id=? ORDER BY p.enabled DESC,p.id LIMIT 1`, instanceID).Scan(&country, &city, &cityEn) == nil {
		return FromListing(country, city, cityEn)
	}
	if instanceID != "" && q.QueryRowContext(ctx, `SELECT COALESCE(p.country,''),COALESCE(p.city,''),COALESCE(p.city_en,'') FROM instance_connector_delivery d JOIN partner_sites p ON lower(p.domain)=lower(d.hostname) WHERE d.instance_id=? LIMIT 1`, instanceID).Scan(&country, &city, &cityEn) == nil {
		return FromListing(country, city, cityEn)
	}
	return Place{}
}

// Located reports whether instanceID has a city of the list (the sale
// gate: a legacy listing text that matches no city does not count).
func Located(ctx context.Context, q RowQuerier, instanceID string) bool {
	return PlaceOf(ctx, q, instanceID).CityID != ""
}

// StoredCities maps every instance with a stored city id to that city.
func StoredCities(ctx context.Context, q Querier) map[string]City {
	out := map[string]City{}
	rows, err := q.QueryContext(ctx, `SELECT instance_id,city_id FROM node_locations`)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var iid, id string
		if rows.Scan(&iid, &id) == nil {
			if c, ok := Lookup(id); ok {
				out[iid] = c
			}
		}
	}
	return out
}

// rewriteListing writes the place into every listing row of instanceID.
func rewriteListing(ctx context.Context, db Execer, instanceID, country, city, cityEn string, now int64) error {
	for _, q := range []string{
		`UPDATE partner_sites SET country=?,city=?,city_en=?,updated=? WHERE id IN (SELECT site_id FROM instance_directory_links WHERE instance_id=?)`,
		`UPDATE partner_sites SET country=?,city=?,city_en=?,updated=? WHERE lower(domain) IN (SELECT lower(hostname) FROM instance_connector_delivery WHERE instance_id=?)`,
	} {
		if _, err := db.ExecContext(ctx, q, country, city, cityEn, now, instanceID); err != nil && !missing(err) {
			return err
		}
	}
	return nil
}

// SetCity stores cityID as the location of instanceID and rewrites its
// listing. The caller checks who may do it and audits it.
func SetCity(ctx context.Context, db Execer, instanceID, cityID, actor string, now int64) (City, error) {
	c, ok := Lookup(cityID)
	if !ok {
		return City{}, ErrUnknownCity
	}
	if _, err := db.ExecContext(ctx, Schema[0]); err != nil {
		return City{}, err
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO node_locations(instance_id,city_id,actor,updated) VALUES(?,?,?,?)
ON CONFLICT(instance_id) DO UPDATE SET city_id=excluded.city_id,actor=excluded.actor,updated=excluded.updated`, instanceID, c.ID, actor, now); err != nil {
		return City{}, err
	}
	return c, rewriteListing(ctx, db, instanceID, c.Country, c.Zh, c.En, now)
}

// ClearCity removes the location of instanceID (listing back to ZZ, no
// city). The caller takes the node off sale and audits it.
func ClearCity(ctx context.Context, db Execer, instanceID string, now int64) error {
	if _, err := db.ExecContext(ctx, `DELETE FROM node_locations WHERE instance_id=?`, instanceID); err != nil && !missing(err) {
		return err
	}
	return rewriteListing(ctx, db, instanceID, "ZZ", "", "", now)
}

// IsTest reports whether instanceID is a test node.
func IsTest(ctx context.Context, q RowQuerier, instanceID string) bool {
	var one int
	return instanceID != "" && q.QueryRowContext(ctx, `SELECT 1 FROM node_test_flags WHERE instance_id=?`, instanceID).Scan(&one) == nil
}

// TestNodes is the set of test nodes.
func TestNodes(ctx context.Context, q Querier) map[string]bool {
	out := map[string]bool{}
	rows, err := q.QueryContext(ctx, `SELECT instance_id FROM node_test_flags`)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var iid string
		if rows.Scan(&iid) == nil {
			out[iid] = true
		}
	}
	return out
}

// MaxReason bounds an audited reason (characters).
const MaxReason = 200

// SetTest turns the 「测试节点」 flag of instanceID on or off. changed is
// false when it already was so.
func SetTest(ctx context.Context, db Execer, instanceID string, on bool, actor, reason string, now int64) (changed bool, err error) {
	if _, err := db.ExecContext(ctx, Schema[1]); err != nil {
		return false, err
	}
	was := IsTest(ctx, db, instanceID)
	if was == on {
		return false, nil
	}
	if on {
		_, err = db.ExecContext(ctx, `INSERT INTO node_test_flags(instance_id,actor,reason,updated) VALUES(?,?,?,?)`, instanceID, actor, reason, now)
	} else {
		_, err = db.ExecContext(ctx, `DELETE FROM node_test_flags WHERE instance_id=?`, instanceID)
	}
	return err == nil, err
}
