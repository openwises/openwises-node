package liveentry

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"

	"openwises/platform/internal/adminpages"
	"openwises/platform/internal/seatcheckout"
)

// Issue #45 round 4: node deletion (soft), bulk cleanup candidates, the
// rich node list and the dashboard numbers. All read the customer store;
// deletion reuses the binding revoke (unbind) and the seat cancel queue.

const liveSubs = `revoked_at=0 AND status IN ('active','past_due','trialing','incomplete')`

const onlineWindow = 15 * 60

func (n nodeAdmin) seatCounts(ctx context.Context, db *sql.DB, id string) (seats, buyers int64) {
	var s1, s2, b int64
	_ = db.QueryRowContext(ctx, `SELECT count(*) FROM seat_subscriptions WHERE instance_id=? AND `+liveSubs, id).Scan(&s1)
	// A manual seat with a subscription row is counted (or not, once
	// revoked) by that row; only grants without one count here.
	_ = db.QueryRowContext(ctx, `SELECT count(*) FROM seat_manual WHERE instance_id=? AND granted=1 AND seat_ref NOT IN (SELECT seat_ref FROM seat_subscriptions)`, id).Scan(&s2)
	_ = db.QueryRowContext(ctx, `SELECT count(*) FROM (SELECT buyer_ref AS k FROM seat_subscriptions WHERE instance_id=? AND `+liveSubs+` UNION SELECT customer_id AS k FROM seat_manual WHERE instance_id=? AND granted=1 AND seat_ref NOT IN (SELECT seat_ref FROM seat_subscriptions)) x`, id, id).Scan(&b)
	return s1 + s2, b
}

func (n nodeAdmin) deregister(ctx context.Context, db *sql.DB, id, confirm string, force bool, actor string) (map[string]any, error) {
	fail := adminpages.RuntimeErr("Node management unavailable")
	host, _, err := n.hostname(id)
	if err != nil {
		return nil, fail
	}
	if confirm != id && (host == "" || confirm != host) {
		return map[string]any{"instance_id": id, "state": "confirm_mismatch"}, nil
	}
	var deleted int
	_ = db.QueryRowContext(ctx, `SELECT count(*) FROM node_deletions WHERE instance_id=?`, id).Scan(&deleted)
	if deleted > 0 {
		return map[string]any{"instance_id": id, "state": "already_deleted"}, nil
	}
	seats, buyers := n.seatCounts(ctx, db, id)
	if seats > 0 && !force {
		return map[string]any{"instance_id": id, "state": "has_seats", "seats": seats, "buyers": buyers}, nil
	}
	var owner string
	_ = db.QueryRowContext(ctx, `SELECT owner_id FROM instance_registrations WHERE instance_id=?`, id).Scan(&owner)
	if owner != "" && n.bindings != nil {
		if b := n.bindings(); b != nil {
			if _, err := b.Perform(ctx, "revoke", map[string]any{"instance_id": id, "mode": "unbind"}, actor); err != nil {
				return nil, fail
			}
		}
	}
	now := n.accounts.Now()
	if host != "" {
		if _, err := db.ExecContext(ctx, `UPDATE partner_sites SET enabled=0,updated=? WHERE domain=?`, now, host); err != nil {
			return nil, fail
		}
	}
	// Blocks buyer sign-in and seat checkout exactly like a suspension.
	if _, err := db.ExecContext(ctx, `INSERT INTO node_suspensions(instance_id,reason,actor,prev_listed,created) VALUES(?,?,?,0,?) ON CONFLICT(instance_id) DO UPDATE SET reason=excluded.reason`, id, "deleted", actor, now); err != nil {
		return nil, fail
	}
	stopped := 0
	if seats > 0 {
		rows, err := db.QueryContext(ctx, `SELECT seat_ref FROM seat_subscriptions WHERE instance_id=? AND `+liveSubs, id)
		if err == nil {
			var refs []string
			for rows.Next() {
				var r string
				if rows.Scan(&r) == nil {
					refs = append(refs, r)
				}
			}
			rows.Close()
			svc := n.accounts.SeatCheckout(nil)
			for _, r := range refs {
				if _, err := svc.AdminCancelRenewal(r); err == nil {
					stopped++
				}
			}
			_, _ = svc.ProcessActions(ctx)
		}
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO node_deletions(instance_id,hostname,owner_id,actor,seats,buyers,created) VALUES(?,?,?,?,?,?,?)`, id, host, owner, actor, seats, buyers, now); err != nil {
		return nil, fail
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO auth_audit(actor,action,at) VALUES(?,?,?)`, "admin-plane:"+actor, fmt.Sprintf("node.delete:%s:host=%s:owner=%s:seats=%d:buyers=%d:billing_stopped=%d:force=%t", id, host, owner, seats, buyers, stopped, force), now); err != nil {
		return nil, fail
	}
	cf := n.purgeCloudflare(ctx, db, id, owner, actor)
	return map[string]any{"instance_id": id, "state": "deleted", "seats": seats, "buyers": buyers, "cloudflare": cf}, nil
}

// nodeRows is every known node (registrations plus registry), newest first.
func (n nodeAdmin) nodeRows(ctx context.Context, db *sql.DB) ([]map[string]any, error) {
	ids := map[string]map[string]any{}
	order := []string{}
	add := func(id string) map[string]any {
		if r, ok := ids[id]; ok {
			return r
		}
		r := map[string]any{"instance_id": id, "hostname": "", "city": "", "country": "", "owner_email": "", "owner_uid": "", "version": "",
			"last_seen": int64(0), "device_revoked": false, "binding": "", "suspended": false, "deleted": false, "listed": "none",
			"seats_used": int64(0), "seats_cap": int64(0), "buyers": int64(0), "revenue_month": "", "state": ""}
		ids[id] = r
		order = append(order, id)
		return r
	}
	rows, err := db.QueryContext(ctx, `SELECT r.instance_id,r.owner_id,COALESCE(a.email,''),COALESCE(r.last_issued_at,0),COALESCE(b.status,''),
CASE WHEN d.revoked_at IS NULL THEN 0 ELSE 1 END FROM instance_registrations r LEFT JOIN accounts a ON a.id=r.owner_id
LEFT JOIN license_authority_bindings b ON b.instance_id=r.instance_id LEFT JOIN instance_identity_devices d ON d.id=r.device_id`)
	if err != nil {
		rows, err = db.QueryContext(ctx, `SELECT r.instance_id,r.owner_id,COALESCE(a.email,''),COALESCE(r.last_issued_at,0),'',0 FROM instance_registrations r LEFT JOIN accounts a ON a.id=r.owner_id`)
		if err != nil {
			return nil, err
		}
	}
	for rows.Next() {
		var id, owner, email, binding string
		var last, revoked int64
		if rows.Scan(&id, &owner, &email, &last, &binding, &revoked) != nil {
			continue
		}
		r := add(id)
		r["owner_uid"], r["owner_email"], r["last_seen"], r["binding"], r["device_revoked"] = owner, email, last, binding, revoked == 1
	}
	rows.Close()
	if h := n.hub(); h != nil && h.Registry != nil {
		if entries, err := h.Registry.List(); err == nil {
			for _, e := range entries {
				r := add(e.InstanceID)
				r["hostname"], r["state"], r["country"] = e.Hostname, e.State, e.Country
				if e.LastSeen > r["last_seen"].(int64) {
					r["last_seen"] = e.LastSeen
				}
				if r["owner_uid"] == "" {
					r["owner_uid"] = e.OwnerID
				}
			}
		}
	}
	monthStart := time.Unix(n.accounts.Now(), 0).UTC()
	monthStart = time.Date(monthStart.Year(), monthStart.Month(), 1, 0, 0, 0, 0, time.UTC)
	for _, id := range order {
		r := ids[id]
		if host := r["hostname"].(string); host != "" {
			var city, country string
			var enabled int64
			if db.QueryRowContext(ctx, `SELECT COALESCE(city,''),country,enabled FROM partner_sites WHERE domain=?`, host).Scan(&city, &country, &enabled) == nil {
				r["city"], r["listed"] = city, map[bool]string{true: "listed", false: "unlisted"}[enabled == 1]
				if country != "" {
					r["country"] = country
				}
			}
		}
		var ver string
		if db.QueryRowContext(ctx, `SELECT version FROM node_release WHERE instance_id=?`, id).Scan(&ver) == nil {
			r["version"] = ver
		}
		var c int
		if db.QueryRowContext(ctx, `SELECT count(*) FROM node_suspensions WHERE instance_id=? AND reason<>'deleted'`, id).Scan(&c) == nil && c > 0 {
			r["suspended"] = true
		}
		if db.QueryRowContext(ctx, `SELECT count(*) FROM node_deletions WHERE instance_id=?`, id).Scan(&c) == nil && c > 0 {
			r["deleted"] = true
		}
		seats, buyers := n.seatCounts(ctx, db, id)
		var capTotal int64
		_ = db.QueryRowContext(ctx, `SELECT COALESCE(sum(max_seats_total),0) FROM node_plans WHERE instance_id=? AND enabled=1`, id).Scan(&capTotal)
		r["seats_used"], r["buyers"], r["seats_cap"] = seats, buyers, capTotal
		if rv, err := db.QueryContext(ctx, `SELECT upper(i.currency),COALESCE(sum(i.amount_minor),0) FROM seat_invoices i JOIN seat_subscriptions s ON s.seat_ref=i.seat_ref WHERE s.instance_id=? AND i.paid_at>=? AND i.refund_status NOT IN ('refunded','lost') GROUP BY upper(i.currency) ORDER BY 1`, id, monthStart.Unix()); err == nil {
			var parts []string
			for rv.Next() {
				var cur string
				var amt int64
				if rv.Scan(&cur, &amt) == nil && amt != 0 {
					parts = append(parts, fmt.Sprintf("%d %s", amt, cur))
				}
			}
			rv.Close()
			r["revenue_month"] = strings.Join(parts, ";")
		}
	}
	out := make([]map[string]any, 0, len(order))
	for _, id := range order {
		out = append(out, ids[id])
	}
	return out, nil
}

// mrr sums live subscriptions' plan price per month (yearly / 12), by currency.
func mrr(ctx context.Context, db *sql.DB) string {
	rows, err := db.QueryContext(ctx, `SELECT upper(o.currency),COALESCE(sum(CASE WHEN o.period='year' THEN o.price_minor/12 WHEN o.period='week' THEN o.price_minor*52/12 ELSE o.price_minor END),0)
FROM seat_subscriptions s JOIN seat_orders o ON o.order_ref=s.seat_ref WHERE s.`+strings.ReplaceAll(liveSubs, "revoked_at", "s.revoked_at")+` GROUP BY upper(o.currency) ORDER BY 1`)
	if err != nil {
		return ""
	}
	defer rows.Close()
	var parts []string
	for rows.Next() {
		var cur string
		var amt int64
		if rows.Scan(&cur, &amt) == nil && amt != 0 {
			parts = append(parts, fmt.Sprintf("%d %s", amt, cur))
		}
	}
	return strings.Join(parts, ";")
}

func (n nodeAdmin) dashboard(ctx context.Context, db *sql.DB) (map[string]any, error) {
	now := n.accounts.Now()
	day := now - now%86400
	series := func(q string) []any {
		out := make([]any, 14)
		for i := range out {
			out[i] = int64(0)
		}
		rows, err := db.QueryContext(ctx, q, day-13*86400)
		if err != nil {
			return out
		}
		defer rows.Close()
		for rows.Next() {
			var d, v int64
			if rows.Scan(&d, &v) == nil {
				if i := (d - (day - 13*86400)) / 86400; i >= 0 && i < 14 {
					out[i] = v
				}
			}
		}
		return out
	}
	var users, nodes, online, seats, ordersToday int64
	_ = db.QueryRowContext(ctx, `SELECT count(*) FROM accounts WHERE role='buyer'`).Scan(&users)
	list, _ := n.nodeRows(ctx, db)
	for _, r := range list {
		if r["deleted"] == true {
			continue
		}
		nodes++
		if now-r["last_seen"].(int64) <= onlineWindow {
			online++
		}
		seats += r["seats_used"].(int64)
	}
	_ = db.QueryRowContext(ctx, `SELECT count(*) FROM seat_orders WHERE paid_at>=?`, day).Scan(&ordersToday)
	return map[string]any{
		"users": users, "nodes": nodes, "online": online, "seats": seats, "orders_today": ordersToday, "mrr": mrr(ctx, db),
		"users_14d":   series(`SELECT created-(created%86400),count(*) FROM accounts WHERE role='buyer' AND created>=? GROUP BY 1`),
		"orders_14d":  series(`SELECT paid_at-(paid_at%86400),count(*) FROM seat_orders WHERE paid_at>=? GROUP BY 1`),
		"revenue_14d": series(`SELECT paid_at-(paid_at%86400),COALESCE(sum(amount_minor),0) FROM seat_invoices WHERE paid_at>=? GROUP BY 1`),
	}, nil
}

// cleanupCandidates are nodes whose device is revoked or that have not
// checked in for 7 days, with no live seats and not yet deleted.
func (n nodeAdmin) cleanupCandidates(ctx context.Context, db *sql.DB) []any {
	list, _ := n.nodeRows(ctx, db)
	now := n.accounts.Now()
	out := []any{}
	for _, r := range list {
		if r["deleted"] == true || r["seats_used"].(int64) > 0 {
			continue
		}
		stale := now-r["last_seen"].(int64) > 7*86400
		if r["device_revoked"] == true || r["binding"] == "revoked" || stale {
			out = append(out, r)
		}
	}
	return out
}

var _ = seatcheckout.ErrNoSeat

// purgeCloudflare removes the node's Cloudflare tunnel, CNAME and IDE
// hostnames with the existing provider purge. The node is always queued
// in node_removals, which the worker's removal pass retries; when this
// process holds the provider it purges at once. Returns removed:<items>,
// nothing, queued or failed; audited as node.cloudflare_purge.
func (n nodeAdmin) purgeCloudflare(ctx context.Context, db *sql.DB, id, owner, actor string) string {
	if owner == "" {
		owner = "admin-plane"
	}
	now := n.accounts.Now()
	_, _ = db.ExecContext(ctx, `INSERT INTO node_removals(instance_id,owner_id,requested,purged,attempts) VALUES(?,?,?,0,0) ON CONFLICT(instance_id) DO NOTHING`, id, owner, now)
	state := "queued"
	if h := n.hub(); h != nil && h.Provider != nil && h.Broker != nil {
		done, err := h.Provider.Purge(h.Broker.Allocation(id))
		switch {
		case err != nil:
			state = "failed"
		case len(done) == 0:
			state = "nothing"
		default:
			state = "removed:" + strings.Join(done, ", ")
		}
		if h.NodeConfig != nil {
			_ = h.NodeConfig.RemovalPurged(id, err == nil)
		}
	}
	_, _ = db.ExecContext(ctx, `INSERT INTO auth_audit(actor,action,at) VALUES(?,?,?)`, "admin-plane:"+actor, "node.cloudflare_purge:"+id+":"+trimCell(state), now)
	return trimCell(state)
}

// cloudflareState reports the node_removals state for node detail.
func cloudflareState(ctx context.Context, db *sql.DB, id string) string {
	var purged, attempts int64
	if err := db.QueryRowContext(ctx, `SELECT purged,attempts FROM node_removals WHERE instance_id=?`, id).Scan(&purged, &attempts); err != nil {
		return ""
	}
	if purged > 0 {
		return fmt.Sprintf("purged:%d", purged)
	}
	return fmt.Sprintf("queued:%d", attempts)
}
