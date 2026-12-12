package liveentry

// node_actions.go — -15t admin node actions from the node list and detail
// (each audited in auth_audit as admin-plane:<admin>):
//
//	set_label     the admin name of the node (node_admin_labels; "" clears).
//	              No owner-set label exists in the centre; this one shows
//	              before the 「城市 #N」 name in the admin pages only.
//	set_location  -18: the node's city by id of the canonical list
//	              (nodeplace; {"city_id"}, no free text). Writes
//	              node_locations and the listing (partner_sites) rows.
//	clear_location  -18: removes the location ({"reason"}, required) and
//	              takes the node off sale (the owner's 「暂停销售」; a
//	              resume needs a city again, nodeconfig location gate).
//	set_test      -18: the 「测试节点」 flag ({"test": true|false,
//	              "reason"}, required): hidden from every public list,
//	              count and buy path.
//	pause_sales   the owner's 「暂停销售」 run by an admin (nodeconfig);
//	resume_sales  「恢复销售」 the same way.

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"unicode/utf8"

	"openwises/platform/internal/adminpages"
	"openwises/platform/internal/nodeconfig"
	"openwises/platform/internal/nodeplace"
)

// NodeAdminLabelSchema is additive DDL (customer plane).
const NodeAdminLabelSchema = `CREATE TABLE IF NOT EXISTS node_admin_labels(instance_id TEXT PRIMARY KEY,label TEXT NOT NULL,actor TEXT NOT NULL,updated INTEGER NOT NULL)`

// NodeLabelMax is the longest admin label (characters).
const NodeLabelMax = 40

func cleanText(s string, maxRunes int) (string, bool) {
	s = strings.TrimSpace(s)
	if !utf8.ValidString(s) || utf8.RuneCountInString(s) > maxRunes || strings.ContainsAny(s, "\x00\r\n\t<>") {
		return "", false
	}
	return s, true
}

func (n nodeAdmin) action(ctx context.Context, db *sql.DB, op, id string, payload map[string]any, actor string) (map[string]any, error) {
	fail := adminpages.RuntimeErr("Node management unavailable")
	now := n.accounts.Now()
	audit := func(action string) error {
		_, err := db.ExecContext(ctx, `INSERT INTO auth_audit(actor,action,at) VALUES(?,?,?)`, "admin-plane:"+actor, action, now)
		return err
	}
	var owner string
	if err := db.QueryRowContext(ctx, `SELECT owner_id FROM instance_registrations WHERE instance_id=? LIMIT 1`, id).Scan(&owner); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return map[string]any{"instance_id": id, "state": "not_found"}, nil
		}
		return nil, fail
	}
	switch op {
	case "set_label":
		raw, ok := payload["label"].(string)
		label, ok2 := cleanText(raw, NodeLabelMax)
		if len(payload) != 2 || !ok || !ok2 {
			return map[string]any{"instance_id": id, "state": "invalid_label"}, nil
		}
		if _, err := db.ExecContext(ctx, NodeAdminLabelSchema); err != nil {
			return nil, fail
		}
		var err error
		if label == "" {
			_, err = db.ExecContext(ctx, `DELETE FROM node_admin_labels WHERE instance_id=?`, id)
		} else {
			_, err = db.ExecContext(ctx, `INSERT INTO node_admin_labels(instance_id,label,actor,updated) VALUES(?,?,?,?)
ON CONFLICT(instance_id) DO UPDATE SET label=excluded.label,actor=excluded.actor,updated=excluded.updated`, id, label, actor, now)
		}
		if err != nil || audit("node.label:"+id) != nil {
			return nil, fail
		}
		return map[string]any{"instance_id": id, "state": map[bool]string{true: "label_cleared", false: "label_saved"}[label == ""]}, nil
	case "set_location":
		raw, ok := payload["city_id"].(string)
		if len(payload) != 2 || !ok {
			return map[string]any{"instance_id": id, "state": "invalid_location"}, nil
		}
		c, err := nodeplace.SetCity(ctx, db, id, raw, "admin-plane:"+actor, now)
		if errors.Is(err, nodeplace.ErrUnknownCity) {
			return map[string]any{"instance_id": id, "state": "invalid_location"}, nil
		}
		if err != nil || audit("node.location:"+id+":"+c.ID) != nil {
			return nil, fail
		}
		return map[string]any{"instance_id": id, "state": "location_saved", "city_id": c.ID}, nil
	case "clear_location", "set_test":
		return n.placeAction(ctx, db, op, id, owner, actor, payload, audit)
	case "pause_sales", "resume_sales":
		if len(payload) != 1 {
			return nil, nodeAdminInvalid()
		}
		nc := &nodeconfig.Service{DB: db, Now: n.accounts.Now}
		var err error
		if op == "pause_sales" {
			err = nc.PauseSales(owner, id)
		} else {
			err = nc.ResumeSales(owner, id)
		}
		var ce *nodeconfig.Error
		switch {
		case errors.Is(err, nodeconfig.ErrNothingOnSale):
			return map[string]any{"instance_id": id, "state": "nothing_on_sale"}, nil
		case errors.As(err, &ce):
			return map[string]any{"instance_id": id, "state": "sales_refused"}, nil
		case err != nil:
			return nil, fail
		}
		state := map[string]string{"pause_sales": "sales_paused", "resume_sales": "sales_resumed"}[op]
		if audit("node."+state+":"+id) != nil {
			return nil, fail
		}
		return map[string]any{"instance_id": id, "state": state}, nil
	}
	return nil, nodeAdminInvalid()
}

// planDraft runs plan_draft (create), plan_draft_publish (direct, only
// with the owner's delegation) and plan_draft_discard (-15t 代建套餐草稿).
func (n nodeAdmin) planDraft(ctx context.Context, db *sql.DB, op, id string, payload map[string]any, actor string) (map[string]any, error) {
	fail := adminpages.RuntimeErr("Node management unavailable")
	nc := &nodeconfig.Service{DB: db, Now: n.accounts.Now}
	for _, s := range nodeconfig.PlanDraftSchema {
		if _, err := db.ExecContext(ctx, s); err != nil {
			return nil, fail
		}
	}
	var owner string
	if err := db.QueryRowContext(ctx, `SELECT owner_id FROM instance_registrations WHERE instance_id=? LIMIT 1`, id).Scan(&owner); err != nil {
		return map[string]any{"instance_id": id, "state": "not_found"}, nil
	}
	audit := func(action string) {
		_, _ = db.ExecContext(ctx, `INSERT INTO auth_audit(actor,action,at) VALUES(?,?,?)`, "admin-plane:"+actor, action, n.accounts.Now())
	}
	refused := func(err error) (map[string]any, error) {
		var ce *nodeconfig.Error
		if errors.As(err, &ce) {
			return map[string]any{"instance_id": id, "state": "refused", "code": ce.Code, "zh": ce.Zh, "en": ce.En}, nil
		}
		return nil, fail
	}
	switch op {
	case "plan_draft":
		str := func(k string) string { s, _ := payload[k].(string); return s }
		num := func(k string) int64 { v, _ := payloadInt64(payload[k]); return v }
		if len(payload) != 9 {
			return nil, nodeAdminInvalid()
		}
		p := nodeconfig.Plan{Name: str("name"), AICategory: str("category"), Seats: num("seats"), PriceMinor: num("price_minor"), Currency: str("currency"), Period: str("period"), MaxSeatsTotal: num("max")}
		did, err := nc.CreatePlanDraft(id, actor, p, str("note"))
		if err != nil {
			return refused(err)
		}
		audit("plan_draft.created:" + id + ":" + did)
		return map[string]any{"instance_id": id, "state": "draft_saved", "draft": did}, nil
	case "plan_draft_publish", "plan_draft_discard":
		did, ok := payload["draft"].(string)
		if len(payload) != 2 || !ok || len(did) > 40 {
			return nil, nodeAdminInvalid()
		}
		var err error
		if op == "plan_draft_publish" {
			err = nc.PublishPlanDraft(owner, id, did, actor, true)
		} else {
			err = nc.DiscardPlanDraft(id, did, actor)
		}
		if err != nil {
			return refused(err)
		}
		state := map[string]string{"plan_draft_publish": "draft_published", "plan_draft_discard": "draft_discarded"}[op]
		audit("plan_draft." + state + ":" + id + ":" + did)
		return map[string]any{"instance_id": id, "state": state}, nil
	}
	return nil, nodeAdminInvalid()
}
