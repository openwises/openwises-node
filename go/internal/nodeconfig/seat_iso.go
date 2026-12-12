package nodeconfig

// seat_iso.go — seat isolation state (node 1.0.19, 2026-11-27). The node's
// seat guard (deploy/node/seat/openwises-seat-guard) self-tests every 10
// minutes and the agent declares the result as one of two caps:
//
//	request  {…,"caps":[…,"seat_iso_ok"]}                      isolated
//	request  {…,"caps":[…,"seat_iso_degraded"],
//	          "seat_iso_codes":["read_node","firewall_off",…]}  partly
//	reply    {…,"accepts":[…,"seat_iso_ok"|"seat_iso_degraded"]}
//
// The agent sends "seat_iso_codes" only after a reply listed one of the
// two caps in "accepts" (an older centre checks the request keys
// exactly). Codes are the guard's finding names; the centre accepts any
// [a-z0-9_]{1,40} code (at most MaxSeatIsoCodes, no duplicates) so a newer
// guard can add codes without a centre release. A malformed list is
// dropped, never allowed to stop the report.
//
// node_seat_iso keeps the latest state per node: result ok|degraded, the
// codes, and since = the start of the current degraded episode (kept
// while the node stays degraded, reset on ok, so an ok→degraded
// regression starts a new episode). A node that declares neither cap
// (older nodes, or a downgrade) loses its row: nothing is shown.

import (
	"regexp"
	"strings"
)

// Seat isolation caps (node 1.0.19).
const (
	CapSeatIsoOK       = "seat_iso_ok"
	CapSeatIsoDegraded = "seat_iso_degraded"
)

// SeatIsoSchema holds each node's latest seat isolation state.
const SeatIsoSchema = `CREATE TABLE IF NOT EXISTS node_seat_iso(instance_id TEXT PRIMARY KEY,result TEXT NOT NULL,codes TEXT NOT NULL DEFAULT '',since INTEGER NOT NULL DEFAULT 0,updated INTEGER NOT NULL)`

// MaxSeatIsoCodes bounds one report.
const MaxSeatIsoCodes = 32

// Seat isolation results.
const (
	SeatIsoResultOK       = "ok"
	SeatIsoResultDegraded = "degraded"
)

var seatIsoCodeRe = regexp.MustCompile(`^[a-z0-9_]{1,40}$`)

// ValidSeatIsoCode reports whether c is a well-formed seat isolation code.
func ValidSeatIsoCode(c string) bool { return seatIsoCodeRe.MatchString(c) }

// parseSeatIsoCodes validates the code list; ok=false drops it.
func parseSeatIsoCodes(v any) ([]string, bool) {
	list, ok := v.([]any)
	if !ok || len(list) > MaxSeatIsoCodes {
		return nil, false
	}
	seen := map[string]bool{}
	out := []string{}
	for _, x := range list {
		s, ok := x.(string)
		if !ok || !ValidSeatIsoCode(s) || seen[s] {
			return nil, false
		}
		seen[s] = true
		out = append(out, s)
	}
	return out, true
}

// seatIsoResult is the declared result ("" = neither cap; degraded wins
// over a contradictory ok).
func seatIsoResult(caps []string) string {
	switch {
	case hasCap(caps, CapSeatIsoDegraded):
		return SeatIsoResultDegraded
	case hasCap(caps, CapSeatIsoOK):
		return SeatIsoResultOK
	}
	return ""
}

// recordSeatIso stores the node's seat isolation state (see file comment).
func recordSeatIso(c ChannelConn, req *Request, now int64) error {
	result := seatIsoResult(req.Caps)
	if result == "" {
		_, err := c.Exec(`DELETE FROM node_seat_iso WHERE instance_id=?`, req.InstanceID)
		if err != nil && missingTable(err) {
			return nil
		}
		return err
	}
	codes, since := "", int64(0)
	if result == SeatIsoResultDegraded {
		codes = strings.Join(req.SeatIsoCodes, ",")
		since = now
		rows, err := c.Query(`SELECT result,since FROM node_seat_iso WHERE instance_id=?`, req.InstanceID)
		if err != nil {
			if missingTable(err) {
				return nil
			}
			return err
		}
		if len(rows) == 1 && rowStr(rows[0], "result") == SeatIsoResultDegraded {
			if prev := rowInt(rows[0], "since"); prev > 0 && prev <= now {
				since = prev
			}
		}
	}
	_, err := c.Exec(`INSERT INTO node_seat_iso(instance_id,result,codes,since,updated) VALUES(?,?,?,?,?)
ON CONFLICT(instance_id) DO UPDATE SET result=excluded.result,codes=excluded.codes,since=excluded.since,updated=excluded.updated`,
		req.InstanceID, result, codes, since, now)
	if err != nil && missingTable(err) {
		return nil
	}
	return err
}
