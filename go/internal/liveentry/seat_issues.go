package liveentry

// seat_issues.go — 席位异常 (-15a, Kris 11-22 proactive seat health): one
// admin list of seats and nodes with a problem a person may need to act
// on, newest first:
//
//	seat_error          Desktop seat_error reports (last 7 days)
//	upstream_signed_out a node's upstream account needs a new sign-in
//	week_stop           a node stopped an upstream account at its weekly line
//	node_offline        a node with paid seats has no heartbeat for 30 min
//	compensation        a seat extended for a capacity drop (30 days)
//
// Row: [kind, instance_id, subject, detail, at, customer_id]. Read only;
// it never changes data. The admin home shows the count (「今天要处理」).
//
// -15r (additive, older admin planes ignore it): "extra" holds the
// structured fields of the upstream rows, keyed by row index
// ({"3": {family, tier, until, week_used}}), and "nodes" names every node
// in the rows ({instance_id: {no, city, city_en, country, hostname}}, see
// nodeNames). Both are dropped when the answer would not fit one channel
// message (seatIssueBudget). The payload {"labels": [instance ids]}
// returns only {"nodes": …} for those nodes (the node alerts page names
// its rows).

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"openwises/platform/internal/nodeconfig"
	"openwises/platform/internal/nodeplace"
)

// seatIssueOffline is the heartbeat age after which a node with paid
// seats is listed (twice the directory's online window).
const seatIssueOffline = 30 * 60

// seatIssueLabelLimit caps one {"labels": […]} request.
const seatIssueLabelLimit = 300

// seatIssueBudget keeps one answer under the configuration channel's
// 64 KiB message cap (configchannel.MaxMessage) with room for framing.
const seatIssueBudget = 60000

// seatIssuesAnswer is the nodeadmin.seat_issues answer: the optional
// "nodes" and then "extra" go first when the answer is too large.
func seatIssuesAnswer(rows []any, extra, nodes map[string]any, now int64) map[string]any {
	out := map[string]any{"rows": rows, "extra": extra, "nodes": nodes, "now": now}
	for _, drop := range []string{"nodes", "extra"} {
		if raw, err := json.Marshal(out); err == nil && len(raw) <= seatIssueBudget {
			break
		}
		delete(out, drop)
	}
	return out
}

func (n nodeAdmin) seatIssues(ctx context.Context, db *sql.DB) (list []any, extras, nodes map[string]any) {
	now := n.accounts.Now()
	type row struct {
		kind, inst, subject, detail string
		at                          int64
		customer                    string
		extra                       map[string]any
	}
	var rows []row
	if rs, err := db.QueryContext(ctx, `SELECT customer_id,at,summary,detail FROM desktop_reports WHERE kind='seat_error' AND at>=? ORDER BY at DESC LIMIT 200`, now-7*86400); err == nil {
		for rs.Next() {
			var cust, sum, det string
			var at int64
			if rs.Scan(&cust, &at, &sum, &det) != nil {
				continue
			}
			var d struct {
				SeatRef string `json:"seat_ref"`
				NodeID  string `json:"node_id"`
				SeenAt  int64  `json:"seen_at"`
			}
			_ = json.Unmarshal([]byte(det), &d)
			if d.SeenAt > 0 && d.SeenAt <= now {
				at = d.SeenAt
			}
			rows = append(rows, row{"seat_error", d.NodeID, d.SeatRef, sum, at, cust, nil})
		}
		rs.Close()
	}
	nc := &nodeconfig.Service{DB: db, Now: n.accounts.Now}
	ids, ups := nc.AllUpstreamProblems(now)
	for i, u := range ups {
		kind := "week_stop"
		if u.SignedOut() {
			kind = "upstream_signed_out"
		}
		detail := u.Family
		if u.Tier != "" {
			detail += " · " + u.Tier
		}
		if u.WeekUsed >= 0 {
			detail += " · " + strconv.FormatInt(u.WeekUsed, 10) + "%"
		}
		if kind == "week_stop" && u.Until > now {
			detail += " · until " + strconv.FormatInt(u.Until, 10)
		}
		extra := map[string]any{"family": u.Family, "tier": u.Tier, "week_used": u.WeekUsed, "until": int64(0)}
		if kind == "week_stop" && u.Until > now {
			extra["until"] = u.Until
		}
		rows = append(rows, row{kind, ids[i], u.Ref, detail, u.Updated, "", extra})
	}
	if rs, err := db.QueryContext(ctx, `SELECT s.instance_id,count(*),COALESCE((SELECT MAX(r.last_issued_at) FROM instance_registrations r WHERE r.instance_id=s.instance_id),0)
 FROM seat_subscriptions s WHERE s.revoked_at=0 AND s.status IN ('active','trialing','past_due') GROUP BY s.instance_id`); err == nil {
		for rs.Next() {
			var inst string
			var seats, seen int64
			if rs.Scan(&inst, &seats, &seen) != nil {
				continue
			}
			if seen > 0 && now-seen > seatIssueOffline {
				rows = append(rows, row{"node_offline", inst, "", strconv.FormatInt(seats, 10), seen, "", nil})
			}
		}
		rs.Close()
	}
	// -15a: every capacity-drop compensation of the last 30 days.
	if rs, err := db.QueryContext(ctx, `SELECT instance_id,seat_ref,customer_id,extend_seconds,amount_minor,currency,created FROM seat_compensations WHERE created>=? ORDER BY created DESC LIMIT 200`, now-30*86400); err == nil {
		for rs.Next() {
			var inst, seat, cust, cur string
			var ext, amount, at int64
			if rs.Scan(&inst, &seat, &cust, &ext, &amount, &cur, &at) != nil {
				continue
			}
			detail := "+" + strconv.FormatInt((ext+3599)/3600, 10) + " h · owed " + strings.ToUpper(cur) + " " + strconv.FormatInt(amount/100, 10) + "." + fmt.Sprintf("%02d", amount%100)
			rows = append(rows, row{"compensation", inst, seat, detail, at, cust, nil})
		}
		rs.Close()
	}
	sort.SliceStable(rows, func(i, j int) bool { return rows[i].at > rows[j].at })
	if len(rows) > 300 {
		rows = rows[:300]
	}
	list, extras = make([]any, 0, len(rows)), map[string]any{}
	insts := make([]string, 0, len(rows))
	for i, r := range rows {
		list = append(list, []any{r.kind, r.inst, r.subject, r.detail, strconv.FormatInt(r.at, 10), r.customer})
		if r.extra != nil {
			extras[strconv.Itoa(i)] = r.extra
		}
		insts = append(insts, r.inst)
	}
	return list, extras, nodeNames(ctx, db, insts)
}

// nodeNames is what the admin pages show for a node instead of its
// instance id: its permanent number (node_numbers, 「#3」) and its
// directory place (partner_sites city / city_en / country, through the
// node's delivered hostname; the -18 stored city first), the 「测试节点」
// flag ("test") and the owner's nickname ("owner_label"; admin pages
// name a test node by it). A node with none of these is left out. Each
// lookup is optional: a missing table or column just leaves that field
// empty.
func nodeNames(ctx context.Context, db *sql.DB, ids []string) map[string]any {
	out := map[string]any{}
	for _, id := range ids {
		if id == "" || out[id] != nil || len(out) >= seatIssueLabelLimit {
			continue
		}
		var no int64
		var host, city, cityEn, country string
		_ = db.QueryRowContext(ctx, `SELECT node_no FROM node_numbers WHERE instance_id=?`, id).Scan(&no)
		var known int
		if no == 0 && validInstanceID(id) && db.QueryRowContext(ctx, `SELECT count(*) FROM instance_registrations WHERE instance_id=?`, id).Scan(&known) == nil && known > 0 {
			// -15t: every node shown in the admin pages has a number, so it
			// is never named by its hostname (the alert mails do the same).
			no, _ = nodeconfig.NodeNumber(ctx, db, id, time.Now().Unix())
		}
		var label string
		_ = db.QueryRowContext(ctx, `SELECT label FROM node_admin_labels WHERE instance_id=?`, id).Scan(&label)
		_ = db.QueryRowContext(ctx, `SELECT COALESCE(hostname,'') FROM instance_connector_delivery WHERE instance_id=?`, id).Scan(&host)
		if host != "" {
			_ = db.QueryRowContext(ctx, `SELECT COALESCE(city,''),COALESCE(country,'') FROM partner_sites WHERE domain=?`, host).Scan(&city, &country)
			_ = db.QueryRowContext(ctx, `SELECT COALESCE(city_en,'') FROM partner_sites WHERE domain=?`, host).Scan(&cityEn)
		}
		// -18: the stored city of the list wins over the listing texts.
		if c, ok := nodeplace.CityOf(ctx, db, id); ok {
			country, city, cityEn = c.Country, c.Zh, c.En
		}
		test := nodeplace.IsTest(ctx, db, id)
		if no == 0 && host == "" && city == "" && country == "" && !test {
			continue
		}
		n := map[string]any{"no": no, "city": city, "city_en": cityEn, "country": country, "hostname": host}
		if label != "" {
			n["label"] = trimCell(label)
		}
		if test {
			n["test"] = true
		}
		var nick string
		if db.QueryRowContext(ctx, `SELECT label FROM node_owner_labels WHERE instance_id=?`, id).Scan(&nick) == nil && strings.TrimSpace(nick) != "" {
			n["owner_label"] = trimCell(strings.TrimSpace(nick))
		}
		out[id] = n
	}
	return out
}

// seatIssueLabels answers {"labels": [instance ids]}.
func seatIssueLabels(ctx context.Context, db *sql.DB, payload map[string]any) (map[string]any, bool) {
	raw, ok := payload["labels"].([]any)
	if len(payload) != 1 || !ok || len(raw) > seatIssueLabelLimit {
		return nil, false
	}
	ids := make([]string, 0, len(raw))
	for _, v := range raw {
		s, ok := v.(string)
		if !ok || len(s) > 200 {
			return nil, false
		}
		ids = append(ids, s)
	}
	return map[string]any{"nodes": nodeNames(ctx, db, ids)}, true
}
