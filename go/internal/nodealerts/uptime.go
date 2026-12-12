package nodealerts

// uptime.go — -15t: per-day online samples for the admin node detail
// (「在线时间线」, uptime %). Every worker alert pass records, for each node
// with a heartbeat, one check and whether it was online then (heartbeat
// within StaleAfter). A day is the UTC calendar day. Rows older than
// UptimeKeepDays are dropped. Nothing about the node beyond the count.

import (
	"database/sql"
	"time"
)

// UptimeSchema is additive DDL (customer plane).
const UptimeSchema = `CREATE TABLE IF NOT EXISTS node_uptime_days(instance_id TEXT NOT NULL,day TEXT NOT NULL,checks INTEGER NOT NULL,online INTEGER NOT NULL,updated INTEGER NOT NULL,PRIMARY KEY(instance_id,day))`

// UptimeKeepDays is how long the daily samples are kept.
const UptimeKeepDays = 35

// UptimeDay is one UTC day of samples.
type UptimeDay struct {
	Day            string
	Checks, Online int64
}

// UptimeSample records one check for every node with a heartbeat.
func UptimeSample(db *sql.DB, now int64) error {
	if db == nil {
		return nil
	}
	if _, err := db.Exec(UptimeSchema); err != nil {
		return err
	}
	beats, err := heartbeats(db)
	if err != nil {
		return err
	}
	day := time.Unix(now, 0).UTC().Format("2006-01-02")
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for iid, hb := range beats {
		on := 0
		if now-hb <= StaleAfter {
			on = 1
		}
		if _, err := tx.Exec(`INSERT INTO node_uptime_days(instance_id,day,checks,online,updated) VALUES(?,?,1,?,?)
ON CONFLICT(instance_id,day) DO UPDATE SET checks=node_uptime_days.checks+1,online=node_uptime_days.online+excluded.online,updated=excluded.updated`, iid, day, on, now); err != nil {
			return err
		}
	}
	cut := time.Unix(now-UptimeKeepDays*86400, 0).UTC().Format("2006-01-02")
	if _, err := tx.Exec(`DELETE FROM node_uptime_days WHERE day<?`, cut); err != nil {
		return err
	}
	return tx.Commit()
}

// UptimeOf returns the node's last `days` UTC days, oldest first; a day
// without samples has Checks 0. ok=false when nothing was ever sampled.
func UptimeOf(db *sql.DB, instanceID string, now int64, days int) ([]UptimeDay, bool) {
	out := make([]UptimeDay, days)
	idx := map[string]int{}
	for i := 0; i < days; i++ {
		d := time.Unix(now-int64(days-1-i)*86400, 0).UTC().Format("2006-01-02")
		out[i].Day = d
		idx[d] = i
	}
	rows, err := db.Query(`SELECT day,checks,online FROM node_uptime_days WHERE instance_id=? AND day>=?`, instanceID, out[0].Day)
	if err != nil {
		return out, false
	}
	defer rows.Close()
	any := false
	for rows.Next() {
		var d string
		var c, o int64
		if rows.Scan(&d, &c, &o) == nil {
			if i, ok := idx[d]; ok {
				out[i].Checks, out[i].Online = c, o
				any = true
			}
		}
	}
	return out, any
}

// UptimePct is the online share of the sampled checks (-1 = no samples).
func UptimePct(days []UptimeDay) int64 {
	var c, o int64
	for _, d := range days {
		c += d.Checks
		o += d.Online
	}
	if c == 0 {
		return -1
	}
	return o * 100 / c
}
