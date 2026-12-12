package liveentry

import (
	"context"
	"database/sql"
	"encoding/json"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"openwises/platform/internal/adminpages"
	"openwises/platform/internal/directory"
	"openwises/platform/internal/nodealerts"
	"openwises/platform/internal/nodeconfig"
	"openwises/platform/internal/nodeplace"
)

// Admin overhaul B2: /admin/nodes for thousands of nodes. One SQL query with
// grouped joins filters, sorts and pages on the server (50 a page); only the
// page's rows get the per-node extras (Claude Max report, alerts). Indexes
// keep it fast (NodePageIndexes); TestNodePage5000 holds it under 300 ms.

// NodePageIndexes are additive indexes the page relies on.
var NodePageIndexes = []string{
	`CREATE INDEX IF NOT EXISTS instance_registrations_instance ON instance_registrations(instance_id,last_issued_at)`,
	`CREATE INDEX IF NOT EXISTS instance_registrations_owner ON instance_registrations(owner_id)`,
	`CREATE INDEX IF NOT EXISTS seat_subscriptions_instance ON seat_subscriptions(instance_id,status,period_end)`,
	`CREATE INDEX IF NOT EXISTS platform_orders_instance ON platform_orders(instance_id,paid_at)`,
	`CREATE INDEX IF NOT EXISTS node_plans_instance_enabled ON node_plans(instance_id,enabled)`,
}

var nodePageSorts = map[string]string{
	"number": "node_no", "newest": "first_seen", "seen": "last_seen", "free": "free_seats", "revenue": "revenue30", "version": "version", "place": "lower(place)",
}

var nodeNumberQuery = regexp.MustCompile(`^#?([0-9]{1,7})$`)

type nodePageTables map[string]bool

func nodePageHave(ctx context.Context, db *sql.DB, names ...string) nodePageTables {
	out := nodePageTables{}
	for _, n := range names {
		var c int
		_ = db.QueryRowContext(ctx, `SELECT count(*) FROM main.sqlite_master WHERE type='table' AND name=?`, n).Scan(&c)
		out[n] = c == 1
	}
	return out
}

// nodePageSQL is the per-node projection (instance level).
func nodePageSQL(t nodePageTables) string {
	cols := []string{"r.instance_id AS instance", "r.owner_id AS owner_uid", "COALESCE(a.email,'') AS owner_email", "r.last_seen AS last_seen", "r.first_seen AS first_seen"}
	joins := []string{"LEFT JOIN accounts a ON a.id=r.owner_id"}
	add := func(ok bool, col, fallback, join string) {
		if ok {
			cols = append(cols, col)
			if join != "" {
				joins = append(joins, join)
			}
		} else {
			cols = append(cols, fallback)
		}
	}
	add(t["node_numbers"], "COALESCE(nn.node_no,0) AS node_no", "0 AS node_no", "LEFT JOIN node_numbers nn ON nn.instance_id=r.instance_id")
	add(t["instance_connector_delivery"], "COALESCE(d.hostname,'') AS hostname", "'' AS hostname", "LEFT JOIN instance_connector_delivery d ON d.instance_id=r.instance_id")
	ps := t["partner_sites"] && t["instance_connector_delivery"]
	add(ps, "COALESCE(ps.city,'') AS city", "'' AS city", "LEFT JOIN partner_sites ps ON ps.domain=d.hostname")
	add(ps && t["partner_sites.city_en"], "COALESCE(ps.city_en,'') AS city_en", "'' AS city_en", "")
	add(ps, "COALESCE(ps.country,'') AS country", "'' AS country", "")
	add(ps, "COALESCE(ps.enabled,0) AS listed", "0 AS listed", "")
	add(t["node_release"], "COALESCE(nr.version,'') AS version", "'' AS version", "LEFT JOIN node_release nr ON nr.instance_id=r.instance_id")
	add(t["node_release"], "COALESCE(nr.auto_update,0) AS auto_update", "0 AS auto_update", "")
	add(t["node_suspensions"], "CASE WHEN su.instance_id IS NULL THEN 0 ELSE 1 END AS suspended", "0 AS suspended",
		"LEFT JOIN (SELECT DISTINCT instance_id FROM node_suspensions WHERE reason<>'deleted') su ON su.instance_id=r.instance_id")
	add(t["node_deletions"], "CASE WHEN de.instance_id IS NULL THEN 0 ELSE 1 END AS deleted", "0 AS deleted",
		"LEFT JOIN (SELECT DISTINCT instance_id FROM node_deletions) de ON de.instance_id=r.instance_id")
	add(t["seat_subscriptions"], "COALESCE(ss.n,0) AS seats_used", "0 AS seats_used",
		"LEFT JOIN (SELECT instance_id,count(*) AS n FROM seat_subscriptions WHERE revoked_at=0 AND status IN ('active','past_due','trialing') AND period_end>:now GROUP BY instance_id) ss ON ss.instance_id=r.instance_id")
	add(t["node_plans"], "COALESCE(np.cap,0) AS seats_cap", "0 AS seats_cap",
		"LEFT JOIN (SELECT instance_id,CAST(SUM(max_seats_total) AS BIGINT) AS cap,CAST(SUM(enabled) AS BIGINT) AS plans_on,count(*) AS plans FROM node_plans GROUP BY instance_id) np ON np.instance_id=r.instance_id")
	add(t["node_plans"], "COALESCE(np.plans_on,0) AS plans_on", "0 AS plans_on", "")
	add(t["node_plans"], "COALESCE(np.plans,0) AS plans", "0 AS plans", "")
	add(t["platform_orders"], "COALESCE(po.rev,0) AS revenue30", "0 AS revenue30",
		"LEFT JOIN (SELECT instance_id,CAST(SUM(gross_minor) AS BIGINT) AS rev FROM platform_orders WHERE paid_at>:since AND refund_status NOT IN ('refunded','dispute_lost') GROUP BY instance_id) po ON po.instance_id=r.instance_id")
	add(t["instance_network_refusals"], "COALESCE(nf.n,0) AS refusals", "0 AS refusals",
		"LEFT JOIN (SELECT instance_id,CAST(SUM(refusals) AS BIGINT) AS n FROM instance_network_refusals WHERE last_at>:since1d GROUP BY instance_id) nf ON nf.instance_id=r.instance_id")
	base := `(SELECT instance_id,MIN(owner_id) AS owner_id,MAX(COALESCE(last_issued_at,0)) AS last_seen,MIN(COALESCE(NULLIF(last_issued_at,0),9000000000)) AS first_seen FROM instance_registrations GROUP BY instance_id) r`
	return "SELECT " + strings.Join(cols, ",") + " FROM " + base + " " + strings.Join(joins, " ")
}

func (n nodeAdmin) page(ctx context.Context, db *sql.DB, payload map[string]any) (map[string]any, error) {
	str := func(k string, max int) (string, bool) {
		v, ok := payload[k]
		if !ok {
			return "", true
		}
		s, ok := v.(string)
		return strings.TrimSpace(s), ok && len(s) <= max
	}
	q, ok1 := str("q", 120)
	status, ok2 := str("status", 12)
	version, ok3 := str("version", 40)
	country, ok4 := str("country", 2)
	region, ok5 := str("region", 4)
	free, ok6 := str("free", 4)
	sortKey, ok7 := str("sort", 10)
	dir, ok8 := str("dir", 4)
	offset, ok9 := payloadInt64(payload["offset"])
	limit, ok10 := payloadInt64(payload["limit"])
	for k := range payload {
		switch k {
		case "q", "status", "version", "country", "region", "free", "sort", "dir", "offset", "limit":
		default:
			return nil, nodeAdminInvalid()
		}
	}
	if status == "" {
		status = "all"
	}
	problemFirst := sortKey == ""
	if sortKey == "" {
		sortKey = "number"
	}
	if dir == "" {
		dir = "asc"
	}
	if !(ok1 && ok2 && ok3 && ok4 && ok5 && ok6 && ok7 && ok8 && ok9 && ok10) || offset < 0 || offset > 1000000 || limit < 1 || limit > 100 ||
		nodePageSorts[sortKey] == "" || dir != "asc" && dir != "desc" || free != "" && free != "yes" ||
		status != "all" && status != "online" && status != "offline" && status != "never" && status != "suspended" && status != "deleted" && status != "attention" {
		return nil, nodeAdminInvalid()
	}
	now := n.accounts.Now()
	t := nodePageHave(ctx, db, "node_numbers", "instance_connector_delivery", "partner_sites", "node_release", "node_suspensions", "node_deletions",
		"seat_subscriptions", "node_plans", "platform_orders", "instance_network_refusals", "instance_seat_reports")
	if t["partner_sites"] {
		var c int
		_ = db.QueryRowContext(ctx, `SELECT count(*) FROM pragma_table_info('partner_sites') WHERE name='city_en'`).Scan(&c)
		t["partner_sites.city_en"] = c > 0
	}
	inner := nodePageSQL(t)
	// Named time parameters in the order they appear.
	var innerArgs []any
	for _, m := range regexp.MustCompile(`:(now|since1d|since)\b`).FindAllStringSubmatch(inner, -1) {
		switch m[1] {
		case "now":
			innerArgs = append(innerArgs, now)
		case "since":
			innerArgs = append(innerArgs, now-30*86400)
		case "since1d":
			innerArgs = append(innerArgs, now-86400)
		}
	}
	inner = regexp.MustCompile(`:(now|since1d|since)\b`).ReplaceAllString(inner, "?")
	online := now - directory.NodeOnlineWindow
	outer := `SELECT *,CASE WHEN deleted=1 THEN 'deleted' WHEN suspended=1 THEN 'suspended' WHEN last_seen=0 THEN 'never' WHEN last_seen>=` + strconv.FormatInt(online, 10) +
		` THEN 'online' ELSE 'offline' END AS state,(seats_cap-seats_used) AS free_seats,COALESCE(NULLIF(city,''),country,'') AS place FROM (` + inner + `) x`
	where, args := []string{}, []any{}
	if q != "" {
		if m := nodeNumberQuery.FindStringSubmatch(q); m != nil {
			no, _ := strconv.ParseInt(m[1], 10, 64)
			where = append(where, "node_no=?")
			args = append(args, no)
		} else {
			like := "%" + strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(strings.ToLower(q)) + "%"
			where = append(where, `(lower(hostname) LIKE ? ESCAPE '\' OR lower(city) LIKE ? ESCAPE '\' OR lower(city_en) LIKE ? ESCAPE '\' OR lower(owner_email) LIKE ? ESCAPE '\' OR lower(country)=? OR instance=?)`)
			args = append(args, like, like, like, like, strings.ToLower(q), q)
		}
	}
	if version != "" {
		where = append(where, "version=?")
		args = append(args, version)
	}
	if country != "" {
		where = append(where, "country=?")
		args = append(args, strings.ToUpper(country))
	}
	if region != "" {
		var codes []string
		for code := range directory.Countries {
			if directory.ContinentOf(code) == region {
				codes = append(codes, "'"+code+"'")
			}
		}
		if len(codes) == 0 {
			return nil, nodeAdminInvalid()
		}
		where = append(where, "country IN ("+strings.Join(codes, ",")+")")
	}
	if free == "yes" {
		where = append(where, "free_seats>0")
	}
	// -15t 「需要处理」: offline over an hour, outdated, open alerts (the
	// same nodealerts.Scan as the 节点告警 badge) or nothing on sale.
	alerts := nodePageAlerts(db, now)
	sql0 := "SELECT * FROM (SELECT *," + nodeProblemSQL(now, n.latestVersion(), alerts) + " AS problem FROM (" + outer + ") y0) y"
	if len(where) > 0 {
		sql0 += " WHERE " + strings.Join(where, " AND ")
	}
	allArgs := append(append([]any{}, innerArgs...), args...)
	counts := map[string]any{}
	rows, err := db.QueryContext(ctx, `SELECT state,count(*) FROM (`+sql0+`) z GROUP BY state`, allArgs...)
	if err != nil {
		return nil, err
	}
	var all int64
	for rows.Next() {
		var s string
		var c int64
		if rows.Scan(&s, &c) == nil {
			counts[s] = c
			if s != "deleted" {
				all += c
			}
		}
	}
	rows.Close()
	counts["all"] = all
	var attention int64
	_ = db.QueryRowContext(ctx, `SELECT count(*) FROM (`+sql0+`) z WHERE state<>'deleted' AND problem=1`, allArgs...).Scan(&attention)
	counts["attention"] = attention
	stateWhere := " WHERE state<>'deleted'"
	switch status {
	case "all":
	case "attention":
		stateWhere = " WHERE state<>'deleted' AND problem=1"
	default:
		stateWhere = " WHERE state='" + status + "'"
	}
	total, _ := counts[status].(int64)
	if status == "all" {
		total = all
	}
	order := nodePageSorts[sortKey] + map[string]string{"asc": " ASC", "desc": " DESC"}[dir] + ",node_no,instance"
	if problemFirst {
		order = "problem DESC," + order
	}
	cols := []string{"instance", "node_no", "hostname", "city", "city_en", "country", "owner_email", "owner_uid", "last_seen", "first_seen", "version", "auto_update",
		"listed", "state", "seats_used", "seats_cap", "plans_on", "plans", "revenue30", "refusals", "problem"}
	rows, err = db.QueryContext(ctx, `SELECT `+strings.Join(cols, ",")+` FROM (`+sql0+`) z`+stateWhere+` ORDER BY `+order+` LIMIT ? OFFSET ?`, append(allArgs, limit, offset)...)
	if err != nil {
		return nil, err
	}
	list := []any{}
	for rows.Next() {
		vals := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if rows.Scan(ptrs...) != nil {
			continue
		}
		m := map[string]any{}
		for i, v := range vals {
			switch x := v.(type) {
			case []byte:
				m[cols[i]] = string(x)
			case string:
				m[cols[i]] = x
			case int64:
				m[cols[i]] = x
			case float64:
				m[cols[i]] = int64(x)
			case nil:
				m[cols[i]] = ""
			default:
				m[cols[i]] = ""
			}
		}
		list = append(list, m)
	}
	rows.Close()
	tests, cities := nodeplace.TestNodes(ctx, db), nodeplace.StoredCities(ctx, db)
	// Per-page extras: the Claude Max accounts the node reports and its
	// Claude limit (4 × Max), node-wide Claude seats in use.
	for _, raw := range list {
		m := raw.(map[string]any)
		id, _ := m["instance"].(string)
		if t["instance_seat_reports"] {
			var seats string
			if db.QueryRowContext(ctx, `SELECT seats FROM instance_seat_reports WHERE instance_id=?`, id).Scan(&seats) == nil {
				var rep struct {
					ClaudeMax *int64 `json:"claude_max"`
				}
				if json.Unmarshal([]byte(seats), &rep) == nil && rep.ClaudeMax != nil {
					m["claude_max"] = *rep.ClaudeMax
				}
			}
		}
		if use, err := nodeconfig.ClaudeNodeUse(ctx, db, id, now, ""); err == nil {
			m["claude_used"] = use.Sold
		}
		// -15t: the node's alerts (same source as the 节点告警 badge), the
		// admin label and the plain problem reasons for the row.
		if a := alerts[id]; len(a) > 0 {
			m["alerts"], m["alert_kind"] = int64(len(a)), a[0]
		} else {
			m["alerts"] = int64(0)
		}
		var label string
		if db.QueryRowContext(ctx, `SELECT label FROM node_admin_labels WHERE instance_id=?`, id).Scan(&label) == nil && label != "" {
			m["label"] = trimCell(label)
		}
		// -18 naming (adminpages.AdminNodeName): the stored city, the
		// 「测试节点」 flag and the owner's nickname.
		if c, ok := cities[id]; ok {
			m["country"], m["city"], m["city_en"] = c.Country, c.Zh, c.En
		}
		m["test"] = tests[id]
		var nick string
		if db.QueryRowContext(ctx, `SELECT label FROM node_owner_labels WHERE instance_id=?`, id).Scan(&nick) == nil && strings.TrimSpace(nick) != "" {
			m["owner_label"] = trimCell(strings.TrimSpace(nick))
		}
	}
	versions := []any{}
	if t["node_release"] {
		if vr, err := db.QueryContext(ctx, `SELECT DISTINCT version FROM node_release WHERE version<>'' ORDER BY version DESC LIMIT 20`); err == nil {
			for vr.Next() {
				var v string
				if vr.Scan(&v) == nil {
					versions = append(versions, v)
				}
			}
			vr.Close()
		}
	}
	return map[string]any{"total": total, "counts": counts, "rows": list, "now": now, "versions": versions, "latest": n.latestVersion()}, nil
}

func (n nodeAdmin) latestVersion() string {
	if n.latest == nil {
		return ""
	}
	return n.latest()
}

func payloadInt64(v any) (int64, bool) {
	switch x := v.(type) {
	case int64:
		return x, true
	case int:
		return int64(x), true
	case float64:
		return int64(x), true
	}
	return 0, false
}

var _ = adminpages.Text

// nodePageAlerts maps instance -> alert kinds from nodealerts.Scan, the
// same source as the 节点告警 badge (-15t: the list column and the badge
// count the same alerts).
func nodePageAlerts(db *sql.DB, now int64) map[string][]string {
	out := map[string][]string{}
	list, err := nodealerts.Scan(db, now, "")
	if err != nil {
		return out
	}
	for _, a := range list {
		out[a.InstanceID] = append(out[a.InstanceID], a.Kind)
	}
	return out
}

var nodeVersionRe = regexp.MustCompile(`^[0-9A-Za-z.+-]{1,40}$`)

// nodeProblemSQL is the 「需要处理」 predicate over the page projection:
// offline over an hour, an older version than the latest, open alerts, or
// no plan on sale (deleted nodes never). Literals only from validated
// values (version pattern, instance id charset).
func nodeProblemSQL(now int64, latest string, alerts map[string][]string) string {
	conds := []string{"(state='offline' AND last_seen<" + strconv.FormatInt(now-3600, 10) + ")", "(state NOT IN ('deleted','never') AND plans_on=0)"}
	if nodeVersionRe.MatchString(latest) {
		conds = append(conds, "(version<>'' AND version<>'"+latest+"')")
	}
	ids := []string{}
	for id := range alerts {
		if validInstanceID(id) && len(ids) < 2000 {
			ids = append(ids, "'"+id+"'")
		}
	}
	if len(ids) > 0 {
		sort.Strings(ids)
		conds = append(conds, "instance IN ("+strings.Join(ids, ",")+")")
	}
	return "CASE WHEN state<>'deleted' AND (" + strings.Join(conds, " OR ") + ") THEN 1 ELSE 0 END"
}
