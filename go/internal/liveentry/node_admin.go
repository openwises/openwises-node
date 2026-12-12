package liveentry

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"openwises/platform/internal/adminpages"
	"openwises/platform/internal/nodeconfig"
	"openwises/platform/internal/portal"
)

// nodeAdmin is the customer-side owner of issue #45 node management: one
// node's detail, directory listing on/off and the ows hostname move. It
// runs only behind the UID-authenticated configuration channel.
type nodeAdmin struct {
	accounts *portal.Accounts
	hub      func() *HubAssembly
	latest   func() string
	bindings func() *adminpages.BindingManagement
}

func (n nodeAdmin) suspend(ctx context.Context, db *sql.DB, id, reason, actor string) (map[string]any, error) {
	fail := adminpages.RuntimeErr("Node management unavailable")
	host, _, err := n.hostname(id)
	if err != nil {
		return nil, fail
	}
	var exists int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM node_suspensions WHERE instance_id=?`, id).Scan(&exists); err != nil {
		return nil, fail
	}
	if exists > 0 {
		return map[string]any{"instance_id": id, "state": "already"}, nil
	}
	prev := int64(-1)
	if host != "" {
		_ = db.QueryRowContext(ctx, `SELECT enabled FROM partner_sites WHERE domain=?`, host).Scan(&prev)
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fail
	}
	defer tx.Rollback()
	now := n.accounts.Now()
	if _, err := tx.ExecContext(ctx, `INSERT INTO node_suspensions(instance_id,reason,actor,prev_listed,created) VALUES(?,?,?,?,?)`, id, reason, actor, prev, now); err != nil {
		return nil, fail
	}
	if prev == 1 {
		if _, err := tx.ExecContext(ctx, `UPDATE partner_sites SET enabled=0,updated=? WHERE domain=?`, now, host); err != nil {
			return nil, fail
		}
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO auth_audit(actor,action,at) VALUES(?,?,?)`, "admin-plane:"+actor, "node.suspend:"+id, now); err != nil {
		return nil, fail
	}
	if err := tx.Commit(); err != nil {
		return nil, fail
	}
	n.billing(ctx, db, id, actor, true)
	return map[string]any{"instance_id": id, "state": "suspended"}, nil
}

func (n nodeAdmin) resume(ctx context.Context, db *sql.DB, id, actor string, audit func(string) error) (map[string]any, error) {
	fail := adminpages.RuntimeErr("Node management unavailable")
	var prev int64
	if err := db.QueryRowContext(ctx, `SELECT prev_listed FROM node_suspensions WHERE instance_id=?`, id).Scan(&prev); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return map[string]any{"instance_id": id, "state": "not_suspended"}, nil
		}
		return nil, fail
	}
	host, _, _ := n.hostname(id)
	if prev == 1 && host != "" {
		if _, err := db.ExecContext(ctx, `UPDATE partner_sites SET enabled=1,updated=? WHERE domain=?`, n.accounts.Now(), host); err != nil {
			return nil, fail
		}
	}
	if _, err := db.ExecContext(ctx, `DELETE FROM node_suspensions WHERE instance_id=?`, id); err != nil {
		return nil, fail
	}
	if err := audit("node.resume:" + id); err != nil {
		return nil, fail
	}
	n.billing(ctx, db, id, actor, false)
	return map[string]any{"instance_id": id, "state": "resumed"}, nil
}

func nodeAdminInvalid() error {
	return fmt.Errorf("%w: Invalid node management request", adminpages.ErrValue)
}

func validInstanceID(id string) bool {
	if id == "" || len(id) > 128 || !utf8.ValidString(id) {
		return false
	}
	for _, r := range id {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.') {
			return false
		}
	}
	return true
}

func (n nodeAdmin) hostname(id string) (string, string, error) {
	h := n.hub()
	if h == nil || h.Registry == nil {
		return "", "", nil
	}
	row, err := h.Registry.Row(id)
	if err != nil || row == nil {
		return "", "", err
	}
	cur, _ := row["hostname"].(string)
	prev, _ := row["previous_hostname"].(string)
	return cur, prev, nil
}

func (n nodeAdmin) Perform(ctx context.Context, op string, payload map[string]any, actor string) (map[string]any, error) {
	// Admin node transfer and bulk owner message (node_transfer.go).
	if out, ok, err := n.transferOp(ctx, op, payload, actor); ok {
		return out, err
	}
	switch op {
	case "page":
		if actor == "" {
			return nil, nodeAdminInvalid()
		}
		out, err := n.page(ctx, n.accounts.DB(), payload)
		if err != nil {
			var ae interface{ Error() string }
			if errors.As(err, &ae) && strings.Contains(err.Error(), "Invalid") {
				return nil, err
			}
			return nil, adminpages.RuntimeErr("Node management unavailable")
		}
		return out, nil
	case "seat_issues":
		if actor == "" {
			return nil, nodeAdminInvalid()
		}
		if len(payload) != 0 {
			// -15r: {"labels": [instance ids]} names those nodes only.
			out, ok := seatIssueLabels(ctx, n.accounts.DB(), payload)
			if !ok {
				return nil, nodeAdminInvalid()
			}
			return out, nil
		}
		rows, extra, nodes := n.seatIssues(ctx, n.accounts.DB())
		return seatIssuesAnswer(rows, extra, nodes, n.accounts.Now()), nil
	case "location_report":
		// -18 (node_place.go): listings that name no city of the list.
		if len(payload) != 0 || actor == "" {
			return nil, nodeAdminInvalid()
		}
		return locationReport(ctx, n.accounts.DB()), nil
	case "list", "dashboard", "cleanup_candidates":
		if len(payload) != 0 || actor == "" {
			return nil, nodeAdminInvalid()
		}
		db := n.accounts.DB()
		var err error
		var out map[string]any
		switch op {
		case "list":
			var rows []map[string]any
			rows, err = n.nodeRows(ctx, db)
			list := make([]any, 0, len(rows))
			for _, r := range rows {
				list = append(list, r)
			}
			out = map[string]any{"rows": list, "now": n.accounts.Now(), "mrr": mrr(ctx, db)}
		case "dashboard":
			out, err = n.dashboard(ctx, db)
		default:
			out = map[string]any{"rows": n.cleanupCandidates(ctx, db), "now": n.accounts.Now()}
		}
		if err != nil {
			return nil, adminpages.RuntimeErr("Node management unavailable")
		}
		return out, nil
	}
	id, ok := payload["instance_id"].(string)
	if !ok || !validInstanceID(id) || actor == "" || len(actor) > 128 || strings.ContainsAny(actor, "\x00\r\n") {
		return nil, nodeAdminInvalid()
	}
	db := n.accounts.DB()
	audit := func(action string) error {
		_, err := db.ExecContext(ctx, `INSERT INTO auth_audit(actor,action,at) VALUES(?,?,?)`, "admin-plane:"+actor, action, n.accounts.Now())
		return err
	}
	switch op {
	case "detail":
		if len(payload) != 1 {
			return nil, nodeAdminInvalid()
		}
		return n.detail(ctx, db, id)
	case "plan_list", "plan_save", "plan_archive":
		// c92a nodeadmin.plan (node_plan_admin.go).
		return n.planOp(ctx, op, id, payload, actor)
	case "plan_draft", "plan_draft_publish", "plan_draft_discard":
		// -15t 代建套餐草稿 (node_actions.go).
		return n.planDraft(ctx, db, op, id, payload, actor)
	case "set_label", "set_location", "clear_location", "set_test", "pause_sales", "resume_sales":
		// -15t admin node actions (node_actions.go).
		return n.action(ctx, db, op, id, payload, actor)
	case "full":
		// -15t: every section of the admin node detail (node_full.go).
		if len(payload) != 1 {
			return nil, nodeAdminInvalid()
		}
		return n.full(ctx, db, id)
	case "tab":
		tab, ok := payload["tab"].(string)
		if len(payload) != 2 || !ok {
			return nil, nodeAdminInvalid()
		}
		out, err := n.accounts.NodeAdminTab(ctx, id, tab)
		if err != nil {
			if strings.Contains(err.Error(), "Invalid") {
				return nil, nodeAdminInvalid()
			}
			return nil, adminpages.RuntimeErr("Node management unavailable")
		}
		out["instance_id"] = id
		return out, nil
	case "release_hold":
		if len(payload) != 1 {
			return nil, nodeAdminInvalid()
		}
		res, err := db.ExecContext(ctx, `UPDATE node_sale_hold SET released_at=?,released_by=? WHERE instance_id=? AND released_at=0`, n.accounts.Now(), actor, id)
		if err != nil {
			return nil, adminpages.RuntimeErr("Node management unavailable")
		}
		if c, _ := res.RowsAffected(); c != 1 {
			return map[string]any{"instance_id": id, "state": "not_held"}, nil
		}
		if err := audit("node.sale_hold_released:" + id); err != nil {
			return nil, adminpages.RuntimeErr("Node management unavailable")
		}
		return map[string]any{"instance_id": id, "state": "released"}, nil
	case "renew_license":
		// 2026-12-04 (Hanoi #3): renew the node's license binding from its
		// owner's tier license; dry run unless apply is true; note required.
		apply, ok1 := payload["apply"].(bool)
		note, ok2 := payload["note"].(string)
		if len(payload) != 3 || !ok1 || !ok2 || note == "" || len(note) > 300 {
			return nil, nodeAdminInvalid()
		}
		r, err := n.accounts.AdminRenewNodeLicense(ctx, id, apply, "admin-plane:"+actor, note)
		if err != nil {
			return nil, adminpages.RuntimeErr("Node management unavailable")
		}
		if r.Applied {
			if err := audit("node.license_renew:" + id + ":" + r.State + ":" + note); err != nil {
				return nil, adminpages.RuntimeErr("Node management unavailable")
			}
		}
		return map[string]any{"instance_id": id, "state": r.State, "applied": r.Applied, "before": bindingMap(r.Before), "after": bindingMap(r.After)}, nil
	case "seat_override":
		// -14b: 「席位上限（覆盖）」; limit "" clears, note required.
		limit, ok1 := payload["limit"].(string)
		note, ok2 := payload["note"].(string)
		if len(payload) != 3 || !ok1 || !ok2 || len(limit) > 6 || len(note) > 1200 {
			return nil, nodeAdminInvalid()
		}
		return n.seatOverride(ctx, db, id, limit, note, actor)
	case "ws_quota":
		// go-centre-94: storage quota of one account on this node; null =
		// back to the node default. Audited by nodeconfig.SetWSQuota.
		ref, ok1 := payload["buyer_ref"].(string)
		raw, ok2 := payload["quota_bytes"]
		if len(payload) != 3 || !ok1 || !ok2 {
			return nil, nodeAdminInvalid()
		}
		var bytes *int64
		if raw != nil {
			v, ok := wsQuotaBytes(raw)
			if !ok {
				return nil, nodeAdminInvalid()
			}
			bytes = &v
		}
		nc := &nodeconfig.Service{DB: db, Now: n.accounts.Now}
		state := "set"
		if bytes == nil {
			state = "default"
		}
		switch err := nc.SetWSQuota(ctx, id, ref, bytes, "admin-plane:"+actor); {
		case errors.Is(err, nodeconfig.ErrWSQuotaValue):
			state = "invalid_quota"
		case errors.Is(err, nodeconfig.ErrWSQuotaRef):
			state = "not_found"
		case err != nil:
			return nil, adminpages.RuntimeErr("Node management unavailable")
		}
		return map[string]any{"instance_id": id, "state": state}, nil
	case "node_policy":
		// -15a: seat policy (week stop line, 5-hour limit) and the
		// enterprise methods switch; note required, audited.
		week, ok1 := payload["week"].(string)
		h5, ok2 := payload["no_h5"].(bool)
		all, ok3 := payload["methods_all"].(bool)
		note, ok4 := payload["note"].(string)
		if len(payload) != 5 || !ok1 || !ok2 || !ok3 || !ok4 || len(week) > 3 || len(note) > 1200 {
			return nil, nodeAdminInvalid()
		}
		return n.nodePolicy(ctx, db, id, week, h5, all, note, actor)
	case "check_update":
		if len(payload) != 1 {
			return nil, nodeAdminInvalid()
		}
		state, err := n.accounts.NodeCheckUpdate(ctx, id, actor)
		if err != nil {
			return nil, adminpages.RuntimeErr("Node management unavailable")
		}
		return map[string]any{"instance_id": id, "state": state}, nil
	case "set_listed":
		listed, ok := payload["listed"].(bool)
		if len(payload) != 2 || !ok {
			return nil, nodeAdminInvalid()
		}
		host, _, err := n.hostname(id)
		if err != nil {
			return nil, adminpages.RuntimeErr("Node management unavailable")
		}
		if host == "" {
			return map[string]any{"instance_id": id, "state": "no_listing"}, nil
		}
		if listed {
			var held int
			if err := db.QueryRowContext(ctx, `SELECT count(*) FROM node_suspensions WHERE instance_id=?`, id).Scan(&held); err != nil {
				return nil, adminpages.RuntimeErr("Node management unavailable")
			}
			if held > 0 {
				return map[string]any{"instance_id": id, "state": "suspended"}, nil
			}
		}
		res, err := db.ExecContext(ctx, `UPDATE partner_sites SET enabled=?,updated=? WHERE domain=?`, map[bool]int{true: 1, false: 0}[listed], n.accounts.Now(), host)
		if err != nil {
			return nil, adminpages.RuntimeErr("Node management unavailable")
		}
		if c, _ := res.RowsAffected(); c != 1 {
			return map[string]any{"instance_id": id, "state": "no_listing"}, nil
		}
		if err := audit(fmt.Sprintf("node.listed:%s:%t", id, listed)); err != nil {
			return nil, adminpages.RuntimeErr("Node management unavailable")
		}
		return map[string]any{"instance_id": id, "state": map[bool]string{true: "listed", false: "unlisted"}[listed]}, nil
	case "suspend":
		reason, ok := payload["reason"].(string)
		if len(payload) != 2 || !ok || len(reason) > 300 || !utf8.ValidString(reason) || strings.ContainsAny(reason, "\x00") {
			return nil, nodeAdminInvalid()
		}
		return n.suspend(ctx, db, id, reason, actor)
	case "resume":
		if len(payload) != 1 {
			return nil, nodeAdminInvalid()
		}
		return n.resume(ctx, db, id, actor, audit)
	case "retire_hostname":
		if len(payload) != 1 {
			return nil, nodeAdminInvalid()
		}
		h := n.hub()
		if h == nil {
			return map[string]any{"instance_id": id, "state": "unavailable"}, nil
		}
		prev, err := h.RetireNodeHostname(id)
		state := "retired"
		switch {
		case err != nil:
			state = "failed"
		case prev == "":
			state = "nothing_to_retire"
		}
		if e := audit(fmt.Sprintf("node.retire_hostname:%s:%s:%s", id, prev, state)); e != nil {
			return nil, adminpages.RuntimeErr("Node management unavailable")
		}
		return map[string]any{"instance_id": id, "state": state}, nil
	case "rotate_sso":
		confirm, ok := payload["confirm"].(string)
		if len(payload) != 2 || !ok || len(confirm) > 300 {
			return nil, nodeAdminInvalid()
		}
		host, _, err := n.hostname(id)
		if err != nil {
			return nil, adminpages.RuntimeErr("Node management unavailable")
		}
		if confirm != id && (host == "" || confirm != host) {
			return map[string]any{"instance_id": id, "state": "confirm_mismatch"}, nil
		}
		h := n.hub()
		if h == nil || h.NodeConfig == nil {
			return map[string]any{"instance_id": id, "state": "unavailable"}, nil
		}
		rev, err := h.NodeConfig.RotateSSO(id)
		if errors.Is(err, nodeconfig.ErrNoNodeConfig) {
			return map[string]any{"instance_id": id, "state": "no_config"}, nil
		}
		if err != nil {
			return nil, adminpages.RuntimeErr("Node management unavailable")
		}
		if err := audit(fmt.Sprintf("node.rotate_sso:%s:rev=%d", id, rev)); err != nil {
			return nil, adminpages.RuntimeErr("Node management unavailable")
		}
		return map[string]any{"instance_id": id, "state": "rotated", "rev": rev}, nil
	case "deregister":
		confirm, ok1 := payload["confirm"].(string)
		force, ok2 := payload["force"].(bool)
		if len(payload) != 3 || !ok1 || !ok2 || len(confirm) > 300 {
			return nil, nodeAdminInvalid()
		}
		return n.deregister(ctx, db, id, confirm, force, actor)
	case "move_hostname":
		if len(payload) != 1 {
			return nil, nodeAdminInvalid()
		}
		h := n.hub()
		if h == nil {
			return map[string]any{"instance_id": id, "state": "unavailable"}, nil
		}
		oldHost, newHost, err := h.MoveNodeHostname(id)
		state := "moved"
		if err != nil {
			state = "failed"
		}
		if e := audit(fmt.Sprintf("node.move_hostname:%s:%s->%s:%s", id, oldHost, newHost, state)); e != nil {
			return nil, adminpages.RuntimeErr("Node management unavailable")
		}
		return map[string]any{"instance_id": id, "state": state, "old": oldHost, "new": newHost}, nil
	}
	return nil, nodeAdminInvalid()
}

// seatOverride sets or clears the node's Claude seat limit override
// through nodeconfig (validated, audited there).
func (n nodeAdmin) seatOverride(ctx context.Context, db *sql.DB, id, limit, note, actor string) (map[string]any, error) {
	nc := &nodeconfig.Service{DB: db, Now: n.accounts.Now}
	state := "set"
	var err error
	if limit == "" {
		var removed bool
		removed, err = nc.ClearClaudeLimitOverride(ctx, id, note, "admin-plane:"+actor)
		state = map[bool]string{true: "cleared", false: "not_set"}[removed]
	} else {
		v, perr := strconv.ParseInt(limit, 10, 64)
		if perr != nil {
			v = 0
		}
		err = nc.SetClaudeLimitOverride(ctx, id, v, note, "admin-plane:"+actor)
	}
	switch {
	case errors.Is(err, nodeconfig.ErrOverrideLimit):
		state = "invalid_limit"
	case errors.Is(err, nodeconfig.ErrOverrideNote):
		state = "note_required"
	case err != nil:
		return nil, adminpages.RuntimeErr("Node management unavailable")
	}
	return map[string]any{"instance_id": id, "state": state, "claude_limit": nc.ClaudeLimit(id)}, nil
}

// nodePolicy stores the node's admin policy through nodeconfig
// (validated, audited there). week "" = node default.
func (n nodeAdmin) nodePolicy(ctx context.Context, db *sql.DB, id, week string, noH5, methodsAll bool, note, actor string) (map[string]any, error) {
	nc := &nodeconfig.Service{DB: db, Now: n.accounts.Now}
	var w int64
	if week != "" {
		v, err := strconv.ParseInt(week, 10, 64)
		if err != nil {
			return map[string]any{"instance_id": id, "state": "invalid_policy"}, nil
		}
		w = v
	}
	err := nc.SetNodePolicy(ctx, id, nodeconfig.NodePolicy{WeekStopPct: w, NoH5Limit: noH5, MethodsAll: methodsAll, Note: note}, "admin-plane:"+actor)
	switch {
	case errors.Is(err, nodeconfig.ErrPolicy):
		return map[string]any{"instance_id": id, "state": "invalid_policy"}, nil
	case errors.Is(err, nodeconfig.ErrOverrideNote):
		return map[string]any{"instance_id": id, "state": "note_required"}, nil
	case err != nil:
		return nil, adminpages.RuntimeErr("Node management unavailable")
	}
	return map[string]any{"instance_id": id, "state": "saved"}, nil
}

func (n nodeAdmin) detail(ctx context.Context, db *sql.DB, id string) (map[string]any, error) {
	out := map[string]any{"instance_id": id, "hostname": "", "previous_hostname": "", "state": "", "last_seen": int64(0),
		"owner_uid": "", "owner_email": "", "last_issued_at": int64(0), "listed": "none", "seats": "", "seats_at": int64(0), "plans": []any{},
		"version": "", "latest": "", "auto_update": false, "health": "unknown", "health_at": int64(0), "broken": "", "seats_used": int64(0), "seats_cap": int64(0), "suspended": false, "suspend_reason": ""}
	if h := n.hub(); h != nil && h.Registry != nil {
		row, err := h.Registry.Row(id)
		if err != nil {
			return nil, adminpages.RuntimeErr("Node management unavailable")
		}
		if row != nil {
			for _, k := range []string{"hostname", "previous_hostname", "state"} {
				if s, ok := row[k].(string); ok {
					out[k] = s
				}
			}
			if v, ok := row["last_seen"].(int64); ok {
				out["last_seen"] = v
			}
		}
	}
	var owner, email string
	var issued sql.NullInt64
	err := db.QueryRowContext(ctx, `SELECT r.owner_id,COALESCE(a.email,''),r.last_issued_at FROM instance_registrations r LEFT JOIN accounts a ON a.id=r.owner_id WHERE r.instance_id=? LIMIT 1`, id).Scan(&owner, &email, &issued)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, adminpages.RuntimeErr("Node management unavailable")
	}
	if errors.Is(err, sql.ErrNoRows) && out["hostname"] == "" {
		return nil, &adminpages.AccountStatusConflict{}
	}
	out["owner_uid"], out["owner_email"], out["last_issued_at"] = owner, email, issued.Int64
	if host, _ := out["hostname"].(string); host != "" {
		var enabled int64
		if e := db.QueryRowContext(ctx, `SELECT enabled FROM partner_sites WHERE domain=?`, host).Scan(&enabled); e == nil {
			out["listed"] = map[bool]string{true: "listed", false: "unlisted"}[enabled == 1]
		}
	}
	var seats string
	var at int64
	if e := db.QueryRowContext(ctx, `SELECT seats,reported_at FROM instance_seat_reports WHERE instance_id=?`, id).Scan(&seats, &at); e == nil {
		if len(seats) > 4000 {
			seats = seats[:4000]
		}
		out["seats"], out["seats_at"] = seats, at
	}
	var ver string
	var auto int64
	if db.QueryRowContext(ctx, `SELECT version,auto_update FROM node_release WHERE instance_id=?`, id).Scan(&ver, &auto) == nil {
		out["version"], out["auto_update"] = ver, auto != 0
	}
	if n.latest != nil {
		out["latest"] = n.latest()
	}
	var checked, since int64
	var broken string
	if db.QueryRowContext(ctx, `SELECT checked_at,broken,broken_since FROM node_chain_health WHERE instance_id=?`, id).Scan(&checked, &broken, &since) == nil {
		out["health_at"] = checked
		if broken == "" || broken == "[]" {
			out["health"] = "ok"
		} else {
			out["health"], out["broken"] = "broken", trimCell(broken)
		}
	}
	var used, manual, capTotal int64
	_ = db.QueryRowContext(ctx, `SELECT count(*) FROM seat_subscriptions WHERE instance_id=? AND revoked_at=0 AND status IN ('active','trialing','past_due')`, id).Scan(&used)
	// Live manual grants only: a revoked or ended manual seat keeps granted=1.
	_ = db.QueryRowContext(ctx, `SELECT count(*) FROM seat_manual m WHERE m.instance_id=? AND m.granted=1 AND NOT EXISTS(SELECT 1 FROM seat_subscriptions s WHERE s.seat_ref=m.seat_ref AND NOT (s.revoked_at=0 AND s.status IN ('active','trialing','past_due')))`, id).Scan(&manual)
	_ = db.QueryRowContext(ctx, `SELECT COALESCE(sum(max_seats_total),0) FROM node_plans WHERE instance_id=? AND enabled=1`, id).Scan(&capTotal)
	// Claude seat limit and its override (-14b 「席位上限（覆盖）」).
	nc := &nodeconfig.Service{DB: db, Now: n.accounts.Now}
	out["claude_limit"], out["claude_reported"] = nc.ClaudeLimit(id), nc.ReportedClaudeLimit(id)
	if o := nc.ClaudeLimitOverrideOf(id); o.Limit > 0 {
		out["claude_override"] = map[string]any{"limit": o.Limit, "note": o.Note, "actor": o.Actor, "created": o.Created}
	}
	// Capacity is never above the Claude limit (Kris 11-22: 4 × Max).
	if rep, err := nodeconfig.LoadSeatReport(ctx, db, id, n.accounts.Now()); err == nil && rep != nil {
		if lim := nc.ClaudeLimit(id); capTotal == 0 || capTotal > lim {
			capTotal = lim
		}
		if rep.Used > used+manual {
			used, manual = rep.Used, 0
		}
	}
	out["seats_used"], out["seats_cap"] = used+manual, capTotal
	out["cloudflare"] = cloudflareState(ctx, db, id)
	var no int64
	if db.QueryRowContext(ctx, `SELECT node_no FROM node_numbers WHERE instance_id=?`, id).Scan(&no) == nil {
		out["node_no"] = no
	}
	var holdReason string
	var holdAt int64
	if db.QueryRowContext(ctx, `SELECT reason,created FROM node_sale_hold WHERE instance_id=? AND released_at=0`, id).Scan(&holdReason, &holdAt) == nil {
		out["sale_hold"] = map[string]any{"reason": holdReason, "since": holdAt}
	}
	uc := nodeconfig.UpdateCheckOf(db, id)
	out["update_check"] = map[string]any{"supported": uc.Supported, "requested_at": uc.RequestedAt}
	// -15a automatic capacity: admin policy + the node's upstream accounts.
	pol := nc.NodePolicyOf(id)
	out["policy"] = map[string]any{"week_stop_pct": pol.WeekStopPct, "no_h5_limit": pol.NoH5Limit, "methods_all": pol.MethodsAll,
		"note": pol.Note, "actor": pol.Actor, "updated": pol.Updated, "methods_active": nc.MethodsAllActive(id)}
	ups := []any{}
	for _, u := range nc.UpstreamStateOf(id) {
		ups = append(ups, []any{u.Ref, u.Family, u.Tier, u.Status, strconv.FormatInt(u.Until, 10), strconv.FormatInt(u.H5Used, 10),
			strconv.FormatInt(u.WeekUsed, 10), strconv.FormatInt(u.WeekReset, 10), strconv.FormatInt(u.Updated, 10)})
	}
	out["upstream"] = ups
	var last string
	if db.QueryRowContext(ctx, `SELECT last FROM node_release WHERE instance_id=?`, id).Scan(&last) == nil && len(last) < 600 {
		out["release_last"] = last
	}
	var reason string
	if db.QueryRowContext(ctx, `SELECT reason FROM node_suspensions WHERE instance_id=?`, id).Scan(&reason) == nil {
		out["suspended"], out["suspend_reason"] = true, reason
	}
	out["billing_paused"], out["billing_pending"], out["billing_failed"] = int64(0), int64(0), int64(0)
	if st, err := n.accounts.SeatCheckout(nil).NodePauseState(ctx, id, "pause"); err == nil {
		out["billing_paused"], out["billing_pending"], out["billing_failed"] = int64(st.Applied), int64(st.Pending), int64(st.Failed)
	}
	rows, e := db.QueryContext(ctx, `SELECT name,seats,price_minor,currency,period,enabled,max_seats_total FROM node_plans WHERE instance_id=? ORDER BY position LIMIT 20`, id)
	if e == nil {
		defer rows.Close()
		plans := []any{}
		for rows.Next() {
			var name, cur, period string
			var s, price, en, max int64
			if rows.Scan(&name, &s, &price, &cur, &period, &en, &max) == nil {
				plans = append(plans, []any{name, s, price, cur, period, en, max})
			}
		}
		out["plans"] = plans
	}
	return out, nil
}

// billing pauses (void) or resumes Stripe collection on the node's seat
// subscriptions (owner 2026-11-20) and audits the outcome. A failed call
// stays pending and is retried by ProcessActions; suspend/resume itself
// does not fail because of Stripe.
func (n nodeAdmin) billing(ctx context.Context, db *sql.DB, id, actor string, pause bool) {
	r, err := n.accounts.SeatCheckout(nil).SetNodeCollectionPaused(ctx, id, pause)
	kind := map[bool]string{true: "node.billing_pause:", false: "node.billing_resume:"}[pause]
	detail := fmt.Sprintf("%s%s:applied=%d,pending=%d,failed=%d", kind, id, r.Applied, r.Pending, r.Failed)
	if err != nil {
		detail = kind + id + ":error"
	}
	if actor == "" {
		actor = "system"
	}
	_, _ = db.ExecContext(ctx, `INSERT INTO auth_audit(actor,action,at) VALUES(?,?,?)`, "admin-plane:"+actor, detail, n.accounts.Now())
}

// bindingMap is a NodeBinding on the wire (nil = none); times also in
// HCM time (UTC+7) for the operator.
func bindingMap(b *portal.NodeBinding) any {
	if b == nil {
		return nil
	}
	return map[string]any{"owner_id": b.OwnerID, "order_id": b.OrderID, "revision": b.Revision, "entitlement_end": b.EntitlementEnd,
		"entitlement_end_hcm": time.Unix(b.EntitlementEnd, 0).In(time.FixedZone("UTC+7", 7*3600)).Format("2006-01-02 15:04 UTC+7"), "status": b.Status, "orphan": b.Orphan,
		"device_id": b.DeviceID, "device_expires_at": b.DeviceExpiresAt, "device_expires_hcm": hcmOrEmpty(b.DeviceExpiresAt), "device_revoked": b.DeviceRevoked}
}

// hcmOrEmpty formats unix seconds in HCM time (UTC+7); 0 reads as "".
func hcmOrEmpty(t int64) string {
	if t == 0 {
		return ""
	}
	return time.Unix(t, 0).In(time.FixedZone("UTC+7", 7*3600)).Format("2006-01-02 15:04 UTC+7")
}

// wsQuotaBytes reads a whole, non-negative byte count of a channel payload.
func wsQuotaBytes(v any) (int64, bool) {
	switch x := v.(type) {
	case float64:
		if x < 0 || x != float64(int64(x)) || x > float64(nodeconfig.WSQuotaMax) {
			return 0, false
		}
		return int64(x), true
	case int64:
		return x, x >= 0 && x <= nodeconfig.WSQuotaMax
	case int:
		return int64(x), x >= 0 && int64(x) <= nodeconfig.WSQuotaMax
	case json.Number:
		n, err := x.Int64()
		return n, err == nil && n >= 0 && n <= nodeconfig.WSQuotaMax
	}
	return 0, false
}
