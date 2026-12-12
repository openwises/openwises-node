package liveentry

// node_full.go — -15t 「节点全部信息」 (Kris: admins see EVERYTHING about
// a node): nodeadmin.full returns, for one node, every section the admin
// detail shows in collapsible blocks — identity, location, health
// (uptime samples, alerts), version, capacity and seats, plans, money,
// network (relays, Desktop performance), workspaces/keys, diagnostics
// and audit. Read only. Every list is bounded and every missing table
// reads as empty. No secret leaves here: no key, token, password,
// connector envelope or configuration body — only presence and age.
// The answer is trimmed to fit one configuration channel message.

import (
	"context"
	"database/sql"
	"encoding/json"
	"openwises/platform/internal/nodeplace"
	"strings"

	"openwises/platform/internal/nodealerts"
	"openwises/platform/internal/nodeconfig"
)

// nodeFullBudget keeps one answer under the channel message cap.
const nodeFullBudget = 60000

// nodeFullRows bounds each list of the answer.
const nodeFullRows = 40

// fullRows runs one read; a failure (missing table) is an empty list.
func fullRows(ctx context.Context, db *sql.DB, cols []string, q string, args ...any) []any {
	out := []any{}
	rows, err := db.QueryContext(ctx, q, args...)
	if err != nil {
		return out
	}
	defer rows.Close()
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
				m[cols[i]] = fullCell(cols[i], string(x))
			case string:
				m[cols[i]] = fullCell(cols[i], x)
			case int64:
				m[cols[i]] = x
			case float64:
				m[cols[i]] = int64(x)
			default:
				m[cols[i]] = ""
			}
		}
		out = append(out, m)
	}
	return out
}

// fullCell trims a text cell; "record" and "detail" are parsed or
// searched here and never sent, so they keep up to 16 KB.
func fullCell(col, s string) string {
	if col == "record" || col == "detail" {
		if len(s) > 16384 {
			s = s[:16384]
		}
		return strings.ToValidUTF8(s, "")
	}
	return trimCell(s)
}

func fullInt(ctx context.Context, db *sql.DB, q string, args ...any) int64 {
	var n sql.NullInt64
	_ = db.QueryRowContext(ctx, q, args...).Scan(&n)
	return n.Int64
}

func fullStr(ctx context.Context, db *sql.DB, q string, args ...any) string {
	var s sql.NullString
	_ = db.QueryRowContext(ctx, q, args...).Scan(&s)
	return trimCell(s.String)
}

// full answers nodeadmin.full.
func (n nodeAdmin) full(ctx context.Context, db *sql.DB, id string) (map[string]any, error) {
	now := n.accounts.Now()
	nc := &nodeconfig.Service{DB: db, Now: n.accounts.Now}
	owner := fullStr(ctx, db, `SELECT owner_id FROM instance_registrations WHERE instance_id=? LIMIT 1`, id)
	host := fullStr(ctx, db, `SELECT hostname FROM instance_connector_delivery WHERE instance_id=?`, id)
	if host == "" {
		if h, _, err := n.hostname(id); err == nil {
			host = h
		}
	}
	no, _ := nodeconfig.NodeNumber(ctx, db, id, now)

	// Identity.
	bound := fullInt(ctx, db, `SELECT MIN(used_at) FROM node_install_codes WHERE instance_id=? AND used_at>0`, id)
	if bound == 0 {
		bound = fullInt(ctx, db, `SELECT assigned_at FROM node_numbers WHERE instance_id=?`, id)
	}
	install := ""
	if r := fullStr(ctx, db, `SELECT reason FROM node_sale_hold WHERE instance_id=?`, id); r != "" {
		install = "hold:" + r
	}
	identity := map[string]any{
		"node_no": no, "hostname": host, "owner_uid": owner,
		"owner_email": fullStr(ctx, db, `SELECT email FROM accounts WHERE id=?`, owner),
		"bound_at":    bound, "install": install,
		"label":   fullStr(ctx, db, `SELECT label FROM node_admin_labels WHERE instance_id=?`, id),
		"caps":    fullStr(ctx, db, `SELECT caps FROM node_caps WHERE instance_id=?`, id),
		"caps_at": fullInt(ctx, db, `SELECT updated FROM node_caps WHERE instance_id=?`, id),
		// node 1.0.19 seat isolation (nodeconfig seat_iso.go): result + codes.
		"seat_iso":       fullStr(ctx, db, `SELECT result FROM node_seat_iso WHERE instance_id=?`, id),
		"seat_iso_codes": fullStr(ctx, db, `SELECT codes FROM node_seat_iso WHERE instance_id=?`, id),
		"tz":             fullStr(ctx, db, `SELECT tz FROM node_locale_hints WHERE instance_id=?`, id),
		"locale":         fullStr(ctx, db, `SELECT locale FROM node_locale_hints WHERE instance_id=?`, id),
	}

	// Location (directory row of the node's hostname) and connector
	// state: usable + age only, never the envelope.
	loc := map[string]any{"country": "", "city": "", "city_en": "", "listed": int64(-1), "connector": int64(-1), "connector_at": int64(0), "origin": ""}
	if host != "" {
		loc["origin"] = "https://" + host
		if l := fullRows(ctx, db, []string{"country", "city", "enabled"}, `SELECT country,city,enabled FROM partner_sites WHERE domain=?`, host); len(l) == 1 {
			m := l[0].(map[string]any)
			loc["country"], loc["city"], loc["listed"] = m["country"], m["city"], m["enabled"]
		}
		loc["city_en"] = fullStr(ctx, db, `SELECT city_en FROM partner_sites WHERE domain=?`, host)
	}
	// -18: the city of the list, the test flag, the owner's nickname
	// (admin and owner views only) and the open location hint.
	pl := nodeplace.PlaceOf(ctx, db, id)
	loc["city_id"], loc["test"] = pl.CityID, nodeplace.IsTest(ctx, db, id)
	loc["owner_label"] = fullStr(ctx, db, `SELECT label FROM node_owner_labels WHERE instance_id=?`, id)
	if h, ok := nodeplace.Hints(ctx, db)[id]; ok {
		loc["hint"] = h.Detail
	}
	// Round trips to our probe points (admin info only; proxied and
	// implausible rows are never used for a location).
	lat := []any{}
	for _, r := range nodeplace.AdminLatency(ctx, db, id, now) {
		lat = append(lat, map[string]any{"probe": r.ProbeID, "median_ms": r.MedianMs, "samples": r.Samples, "proxied": r.Proxied, "plausible": r.Plausible})
	}
	loc["latency"] = lat
	if l := fullRows(ctx, db, []string{"usable", "updated_at"}, `SELECT usable,updated_at FROM instance_connector_delivery WHERE instance_id=?`, id); len(l) == 1 {
		m := l[0].(map[string]any)
		loc["connector"], loc["connector_at"] = m["usable"], m["updated_at"]
	}

	// Health.
	days30, sampled := nodealerts.UptimeOf(db, id, now, 30)
	timeline := []any{}
	for _, d := range days30 {
		timeline = append(timeline, []any{d.Day, d.Checks, d.Online})
	}
	up7, up30 := int64(-1), int64(-1)
	if sampled {
		up7, up30 = nodealerts.UptimePct(days30[23:]), nodealerts.UptimePct(days30)
	}
	alerts := []any{}
	if owner != "" {
		if list, err := nodealerts.Scan(db, now, owner); err == nil {
			for _, a := range list {
				if a.InstanceID == id {
					alerts = append(alerts, map[string]any{"kind": a.Kind, "since": a.Since, "detail": trimCell(a.Detail)})
				}
			}
		}
	}
	health := map[string]any{
		"last_seen":  fullInt(ctx, db, `SELECT MAX(last_issued_at) FROM instance_registrations WHERE instance_id=?`, id),
		"polled":     fullInt(ctx, db, `SELECT polled FROM node_config WHERE instance_id=?`, id),
		"rev":        fullInt(ctx, db, `SELECT rev FROM node_config WHERE instance_id=?`, id),
		"applied":    fullInt(ctx, db, `SELECT applied_rev FROM node_config WHERE instance_id=?`, id),
		"applied_at": fullInt(ctx, db, `SELECT applied_at FROM node_config WHERE instance_id=?`, id),
		"timeline":   timeline, "up7": up7, "up30": up30, "alerts": alerts,
		"history":    fullRows(ctx, db, []string{"day", "kind", "occurrences"}, `SELECT day,kind,occurrences FROM node_alert_daily WHERE instance_id=? ORDER BY day DESC,kind LIMIT ?`, id, nodeFullRows),
		"refusals24": fullInt(ctx, db, `SELECT SUM(refusals) FROM instance_network_refusals WHERE instance_id=? AND last_at>?`, id, now-86400),
		"auth_fail":  fullInt(ctx, db, `SELECT SUM(failures) FROM instance_auth_failures WHERE instance_id=? AND last_at>?`, id, now-86400),
		"chain":      fullRows(ctx, db, []string{"checked_at", "broken", "broken_since"}, `SELECT checked_at,broken,broken_since FROM node_chain_health WHERE instance_id=?`, id),
		"outage":     fullRows(ctx, db, []string{"outage_since", "state", "attempts"}, `SELECT outage_since,state,attempts FROM node_alert_mail WHERE instance_id=?`, id),
	}

	// Version and the update requests (owner and admin).
	like := "%:" + strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(id) + "%"
	version := map[string]any{
		"history": fullRows(ctx, db, []string{"actor", "action", "at"}, `SELECT COALESCE(actor,''),COALESCE(action,''),COALESCE(at,0) FROM auth_audit WHERE (action LIKE 'node.check_update%' OR action LIKE 'node.update%' OR action LIKE 'node.release%' OR action LIKE 'node.auto_update%') AND action LIKE ? ESCAPE '\' ORDER BY at DESC LIMIT ?`, like, 20),
	}

	// Seats: buyer, plan, dates, renewal, usage and workspace state.
	seats := fullRows(ctx, db, []string{"seat_ref", "buyer_uid", "buyer", "plan", "status", "created", "period_end", "cancel", "revoked_at", "manual"},
		`SELECT s.seat_ref,COALESCE(mb.customer_id,''),COALESCE(a.email,''),COALESCE(o.plan_name,''),s.status,s.created,s.period_end,s.cancel_at_period_end,s.revoked_at,
 (SELECT count(*) FROM seat_manual m WHERE m.seat_ref=s.seat_ref)
 FROM seat_subscriptions s LEFT JOIN market_buyers mb ON mb.buyer_ref=s.buyer_ref LEFT JOIN accounts a ON a.id=mb.customer_id LEFT JOIN seat_orders o ON o.order_ref=s.seat_ref
 WHERE s.instance_id=? ORDER BY s.revoked_at<>0,s.period_end DESC LIMIT ?`, id, nodeFullRows)
	if len(seats) == 0 {
		seats = fullRows(ctx, db, []string{"seat_ref", "buyer_uid", "buyer", "plan", "status", "created", "period_end", "cancel", "revoked_at", "manual"},
			`SELECT s.seat_ref,COALESCE(mb.customer_id,''),COALESCE(a.email,''),COALESCE(o.plan_name,''),s.status,s.created,s.period_end,s.cancel_at_period_end,s.revoked_at,0
 FROM seat_subscriptions s LEFT JOIN market_buyers mb ON mb.buyer_ref=s.buyer_ref LEFT JOIN accounts a ON a.id=mb.customer_id LEFT JOIN seat_orders o ON o.order_ref=s.seat_ref
 WHERE s.instance_id=? ORDER BY s.revoked_at<>0,s.period_end DESC LIMIT ?`, id, nodeFullRows)
	}
	for _, raw := range seats {
		s := raw.(map[string]any)
		ref, _ := s["seat_ref"].(string)
		var usage string
		var uAt int64
		if db.QueryRowContext(ctx, `SELECT usage,updated FROM node_seat_usage WHERE seat_ref=?`, ref).Scan(&usage, &uAt) == nil {
			m := map[string]nodeconfig.UsagePct{}
			if json.Unmarshal([]byte(usage), &m) == nil {
				var h5, wk int64 = -1, -1
				for _, u := range m {
					h5, wk = max(h5, u.H5), max(wk, u.Week)
				}
				s["h5"], s["week"], s["usage_at"] = h5, wk, uAt
			}
		}
		var doc string
		var wAt int64
		if db.QueryRowContext(ctx, `SELECT doc,updated FROM node_seat_workspace WHERE seat_ref=?`, ref).Scan(&doc, &wAt) == nil {
			var w struct {
				Workspace string   `json:"workspace"`
				Key       string   `json:"public_key_fingerprint"`
				Missing   []string `json:"missing"`
			}
			if json.Unmarshal([]byte(doc), &w) == nil {
				miss := []any{}
				for _, x := range w.Missing {
					if len(miss) < 8 && len(x) <= 60 {
						miss = append(miss, x)
					}
				}
				s["ws"], s["ws_key"], s["ws_missing"], s["ws_at"] = w.Workspace != "", w.Key != "", miss, wAt
			}
		}
		if uid, _ := s["buyer_uid"].(string); uid != "" {
			s["device_keys"] = fullInt(ctx, db, `SELECT count(*) FROM account_device_keys WHERE uid=?`, uid)
			s["last_use"] = fullInt(ctx, db, `SELECT MAX(at) FROM desktop_perf WHERE customer_id=? AND instance_id=?`, uid, id)
		}
		if len(ref) > 12 {
			s["seat_ref"] = ref[:12]
		}
	}
	capacity := map[string]any{"claude_limit": nc.ClaudeLimit(id), "claude_reported": nc.ReportedClaudeLimit(id),
		"manual": fullInt(ctx, db, `SELECT count(*) FROM seat_manual m WHERE m.instance_id=? AND m.granted=1 AND NOT EXISTS(SELECT 1 FROM seat_subscriptions s WHERE s.seat_ref=m.seat_ref AND NOT (s.revoked_at=0 AND s.status IN ('active','trialing','past_due') AND s.period_end>?))`, id, now),
		"active": fullInt(ctx, db, `SELECT count(*) FROM seat_subscriptions WHERE instance_id=? AND revoked_at=0 AND status IN ('active','trialing','past_due') AND period_end>?`, id, now)}
	if use, err := nodeconfig.ClaudeNodeUse(ctx, db, id, now, ""); err == nil {
		capacity["claude_sold"] = use.Sold
	}
	if o := nc.ClaudeLimitOverrideOf(id); o.Limit > 0 {
		capacity["override"] = o.Limit
	}
	if paused, at := nc.SalesPaused(id); paused {
		capacity["sales_paused"] = at
	}

	// Plans with sold counts and their change history.
	plans := fullRows(ctx, db, []string{"plan_id", "name", "category", "seats", "price", "currency", "period", "enabled", "max", "limits", "created", "updated"},
		`SELECT plan_id,name,ai_category,seats,price_minor,currency,period,enabled,max_seats_total,limits,created,updated FROM node_plans WHERE instance_id=? ORDER BY position LIMIT ?`, id, nodeFullRows)
	sold := map[int64]int64{}
	for _, r := range fullRows(ctx, db, []string{"plan_id", "n"}, `SELECT o.plan_id,count(*) FROM seat_subscriptions s JOIN seat_orders o ON o.order_ref=s.seat_ref
 WHERE s.instance_id=? AND s.revoked_at=0 AND s.status IN ('active','trialing','past_due') GROUP BY o.plan_id`, id) {
		m := r.(map[string]any)
		pid, _ := m["plan_id"].(int64)
		c, _ := m["n"].(int64)
		sold[pid] = c
	}
	for _, raw := range plans {
		m := raw.(map[string]any)
		pid, _ := m["plan_id"].(int64)
		m["sold"] = sold[pid]
	}
	drafts := []any{}
	for _, d := range nc.PlanDrafts(id) {
		drafts = append(drafts, map[string]any{"id": d.ID, "name": d.Plan.Name, "category": d.Plan.AICategory, "seats": d.Plan.Seats, "price": d.Plan.PriceMinor,
			"currency": d.Plan.Currency, "period": d.Plan.Period, "max": d.Plan.MaxSeatsTotal, "note": trimCell(d.Note), "state": d.State, "created": d.Created})
	}
	capacity["delegation"] = nc.PlanDelegation(id)
	planHistory := fullRows(ctx, db, []string{"actor", "action", "at"}, `SELECT COALESCE(actor,''),COALESCE(action,''),COALESCE(at,0) FROM auth_audit WHERE (action LIKE 'node.plan%' OR action LIKE 'node.sales%' OR action LIKE 'plan_draft.%') AND action LIKE ? ESCAPE '\' ORDER BY at DESC LIMIT 20`, like)

	// Money (minor units per currency).
	money := map[string]any{
		"d30":     fullRows(ctx, db, []string{"currency", "gross", "fee", "net", "n"}, `SELECT currency,SUM(gross_minor),SUM(fee_minor),SUM(net_minor),count(*) FROM platform_orders WHERE instance_id=? AND paid_at>? AND refund_status NOT IN ('refunded','dispute_lost') GROUP BY currency ORDER BY currency`, id, now-30*86400),
		"all":     fullRows(ctx, db, []string{"currency", "gross", "fee", "net", "n"}, `SELECT currency,SUM(gross_minor),SUM(fee_minor),SUM(net_minor),count(*) FROM platform_orders WHERE instance_id=? AND refund_status NOT IN ('refunded','dispute_lost') GROUP BY currency ORDER BY currency`, id),
		"payouts": fullRows(ctx, db, []string{"status", "currency", "net", "n"}, `SELECT payout_status,currency,SUM(net_minor),count(*) FROM platform_orders WHERE instance_id=? GROUP BY payout_status,currency ORDER BY payout_status,currency`, id),
		"debt":    fullRows(ctx, db, []string{"currency", "amount", "n"}, `SELECT currency,SUM(amount_minor),count(*) FROM sharer_owed_entries WHERE sharer_uid=? GROUP BY currency`, owner),
		"refunds": fullRows(ctx, db, []string{"currency", "amount", "n"}, `SELECT r.currency,SUM(r.amount_minor),count(*) FROM seat_refunds r JOIN seat_subscriptions s ON s.seat_ref=r.seat_ref WHERE s.instance_id=? GROUP BY r.currency`, id),
		"comp":    fullRows(ctx, db, []string{"n", "seconds"}, `SELECT count(*),COALESCE(SUM(extend_seconds),0) FROM seat_compensations WHERE instance_id=?`, id),
		"frozen":  fullInt(ctx, db, `SELECT since FROM payout_freezes WHERE sharer_uid=? AND released_at=0`, owner),
	}

	// Network: relay settings and the Desktop performance samples.
	network := map[string]any{
		"relay": fullRows(ctx, db, []string{"scope", "name", "value"}, `SELECT scope,name,value FROM relay_settings WHERE scope=? OR scope='global'`, id),
		"relays": func() []any {
			out := []any{}
			if list, err := nc.NodeRelays(id); err == nil {
				for _, r := range list {
					out = append(out, map[string]any{"id": r.ID, "region": r.Region, "state": r.State})
				}
			}
			return out
		}(),
		"perf": perfRows(fullRows(ctx, db, []string{"at", "app_ver", "os", "route", "transport", "country", "isp", "record"},
			`SELECT at,app_ver,os,route,transport,country,isp,record FROM desktop_perf WHERE instance_id=? ORDER BY at DESC LIMIT 20`, id)),
		"perf_n": fullInt(ctx, db, `SELECT count(*) FROM desktop_perf WHERE instance_id=? AND at>?`, id, now-7*86400),
	}

	// Diagnostics: Desktop reports of this node's buyers; seat problems.
	diag := fullRows(ctx, db, []string{"customer", "at", "kind", "version", "os", "result", "summary", "code", "detail"},
		`SELECT customer_id,at,kind,version,os,result,summary,code,detail FROM desktop_reports WHERE customer_id IN (SELECT customer_id FROM market_buyers WHERE instance_id=?) ORDER BY at DESC LIMIT 20`, id)
	for _, raw := range diag {
		m := raw.(map[string]any)
		d, _ := m["detail"].(string)
		m["here"] = strings.Contains(d, id) || host != "" && strings.Contains(d, host)
		delete(m, "detail")
	}
	issues := []any{}
	if rows, _, _ := n.seatIssues(ctx, db); rows != nil {
		for _, r := range rows {
			if row, ok := r.([]any); ok && len(row) >= 5 {
				if iid, _ := row[1].(string); iid == id && len(issues) < 20 {
					issues = append(issues, row)
				}
			}
		}
	}

	audit := fullRows(ctx, db, []string{"actor", "action", "at"}, `SELECT COALESCE(actor,''),COALESCE(action,''),COALESCE(at,0) FROM auth_audit WHERE action LIKE ? ESCAPE '\' ORDER BY at DESC LIMIT ?`, like, nodeFullRows)

	out := map[string]any{"instance_id": id, "now": now, "identity": identity, "location": loc, "health": health, "version": version,
		"seats": seats, "capacity": capacity, "plans": plans, "plan_drafts": drafts, "plan_history": planHistory, "money": money, "network": network,
		"diagnostics": diag, "issues": issues, "audit": audit}
	return fitAnswer(out), nil
}

// perfRows keeps the plain numbers of a performance record (rtt, open,
// echo in ms; outcome) and drops the record itself.
func perfRows(rows []any) []any {
	for _, raw := range rows {
		m := raw.(map[string]any)
		rec, _ := m["record"].(string)
		delete(m, "record")
		var r map[string]any
		if json.Unmarshal([]byte(rec), &r) != nil {
			continue
		}
		for _, k := range []string{"rtt", "open", "echo"} {
			if v, ok := r[k].(float64); ok && v >= 0 && v < 1e7 {
				m[k] = int64(v)
			}
		}
		if s, ok := r["outcome"].(string); ok && len(s) <= 40 {
			m["outcome"] = s
		}
	}
	return rows
}

// fitAnswer drops the tails of the longest lists until the answer fits
// one channel message; "trimmed" tells the page.
func fitAnswer(out map[string]any) map[string]any {
	for _, key := range []string{"audit", "diagnostics", "plan_history", "seats", "plans", "issues"} {
		for {
			raw, err := json.Marshal(out)
			if err != nil || len(raw) <= nodeFullBudget {
				return out
			}
			l, _ := out[key].([]any)
			if len(l) <= 5 {
				break
			}
			out[key] = l[:len(l)/2]
			out["trimmed"] = true
		}
	}
	raw, _ := json.Marshal(out)
	if len(raw) > nodeFullBudget {
		for _, key := range []string{"network", "money"} {
			out[key] = map[string]any{}
		}
		out["trimmed"] = true
	}
	return out
}
