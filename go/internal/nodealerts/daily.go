package nodealerts

// daily.go (-15r, owner Kris): repeats of one alert on one node are
// grouped per calendar day. A flapping node used to get one mail per
// outage; now each (node, alert kind) gets at most one owner mail per
// UTC day (the centre clock, the same UTC that Time prints in every
// alert and mail), and that mail says how often the alert was raised
// that day.
//
//   - Every mail pass counts the occurrences of the mailable kinds
//     (stale, reports_refused, chain) it sees in node_alert_daily: one
//     per distinct Since (a new outage / refusal streak / chain break)
//     per day, also for short ones that recover before they are mailed.
//   - The per-outage claim (node_alert_mail, node_alert_report_mail,
//     node_alert_chain_mail) is unchanged and still written before any
//     send. After the claim, the day slot is taken (mailed_since) before
//     the send; when another outage of the same kind already took
//     today's slot, the claimed outage is marked 'grouped' and never
//     mailed, also not on a later day. A failed send gives the slot back.
//   - Rows older than DailyKeepDays are removed.

import (
	"database/sql"
	"strconv"
	"time"
)

// DailyKeepDays is how long day rows are kept.
const DailyKeepDays = 8

// DailySchema is applied with Schema.
const DailySchema = `CREATE TABLE IF NOT EXISTS node_alert_daily(instance_id TEXT NOT NULL,kind TEXT NOT NULL,day TEXT NOT NULL,occurrences INTEGER NOT NULL,last_since INTEGER NOT NULL,mailed_since INTEGER NOT NULL,updated_at INTEGER NOT NULL,PRIMARY KEY(instance_id,kind,day))`

// Day is the UTC calendar day of a centre timestamp ("2006-01-02").
func Day(ts int64) string { return time.Unix(ts, 0).UTC().Format("2006-01-02") }

func mailable(kind string) bool {
	return kind == KindStale || kind == KindReports || kind == KindChain
}

type dayRow struct{ occurrences, lastSince int64 }

// recordOccurrences counts today's alert occurrences (see the file
// comment) and prunes old rows.
func recordOccurrences(db *sql.DB, alerts []Alert, now int64) error {
	day := Day(now)
	if _, err := db.Exec(`DELETE FROM node_alert_daily WHERE day<?`, Day(now-DailyKeepDays*86400)); err != nil {
		return err
	}
	seen := map[string]dayRow{}
	rows, err := db.Query(`SELECT instance_id,kind,occurrences,last_since FROM node_alert_daily WHERE day=?`, day)
	if err != nil {
		return err
	}
	for rows.Next() {
		var iid, kind string
		var r dayRow
		if err := rows.Scan(&iid, &kind, &r.occurrences, &r.lastSince); err != nil {
			rows.Close()
			return err
		}
		seen[iid+"\x00"+kind] = r
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, a := range alerts {
		if !mailable(a.Kind) || a.OwnerEmail == "" {
			continue
		}
		key := a.InstanceID + "\x00" + a.Kind
		if r, ok := seen[key]; ok && r.lastSince == a.Since {
			continue
		}
		if _, err := db.Exec(`INSERT INTO node_alert_daily(instance_id,kind,day,occurrences,last_since,mailed_since,updated_at) VALUES(?,?,?,1,?,0,?)
 ON CONFLICT(instance_id,kind,day) DO UPDATE SET
 occurrences=CASE WHEN node_alert_daily.last_since<>excluded.last_since THEN node_alert_daily.occurrences+1 ELSE node_alert_daily.occurrences END,
 last_since=excluded.last_since,updated_at=excluded.updated_at`,
			a.InstanceID, a.Kind, day, a.Since, now); err != nil {
			return err
		}
		seen[key] = dayRow{lastSince: a.Since}
	}
	return nil
}

// takeDaySlot reserves today's mail of (instance, kind) for the outage
// since. It returns false when another outage already holds it, and
// today's occurrence count.
func takeDaySlot(db *sql.DB, a Alert, now int64) (bool, int64, error) {
	day := Day(now)
	if _, err := db.Exec(`INSERT INTO node_alert_daily(instance_id,kind,day,occurrences,last_since,mailed_since,updated_at) VALUES(?,?,?,1,?,0,?) ON CONFLICT(instance_id,kind,day) DO NOTHING`,
		a.InstanceID, a.Kind, day, a.Since, now); err != nil {
		return false, 0, err
	}
	res, err := db.Exec(`UPDATE node_alert_daily SET mailed_since=?,updated_at=? WHERE instance_id=? AND kind=? AND day=? AND (mailed_since=0 OR mailed_since=?)`,
		a.Since, now, a.InstanceID, a.Kind, day, a.Since)
	if err != nil {
		return false, 0, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, 0, err
	}
	var count int64
	if err := db.QueryRow(`SELECT occurrences FROM node_alert_daily WHERE instance_id=? AND kind=? AND day=?`, a.InstanceID, a.Kind, day).Scan(&count); err != nil && err != sql.ErrNoRows {
		return false, 0, err
	}
	return n == 1, count, nil
}

// releaseDaySlot gives today's slot back after a failed send.
func releaseDaySlot(db *sql.DB, a Alert, now int64) error {
	_, err := db.Exec(`UPDATE node_alert_daily SET mailed_since=0,updated_at=? WHERE instance_id=? AND kind=? AND day=? AND mailed_since=?`,
		now, a.InstanceID, a.Kind, Day(now), a.Since)
	return err
}

// dayCount is the occurrence line of a mail (zh, en); empty for the
// first occurrence of the day. Each ends with a line break.
func dayCount(n int64) (zh, en string) {
	if n < 2 {
		return "", ""
	}
	s := strconv.FormatInt(n, 10)
	return zhEn("今天（UTC）已出现 "+s+" 次。\n", "This happened "+s+" times today (UTC).\n")
}
