package liveentry

// node_place.go — the -18 admin location ops besides set_location
// (node_actions.go): clear_location and set_test. Both need a reason and
// are audited in auth_audit as admin-plane:<admin> with the reason.

import (
	"context"
	"database/sql"
	"errors"

	"openwises/platform/internal/adminpages"
	"openwises/platform/internal/nodeconfig"
	"openwises/platform/internal/nodeplace"
)

func (n nodeAdmin) placeAction(ctx context.Context, db *sql.DB, op, id, owner, actor string, payload map[string]any, audit func(string) error) (map[string]any, error) {
	fail := adminpages.RuntimeErr("Node management unavailable")
	raw, _ := payload["reason"].(string)
	reason, ok := cleanText(raw, nodeplace.MaxReason)
	if !ok || reason == "" {
		return map[string]any{"instance_id": id, "state": "reason_required"}, nil
	}
	now := n.accounts.Now()
	switch op {
	case "clear_location":
		if len(payload) != 2 {
			return nil, nodeAdminInvalid()
		}
		if err := nodeplace.ClearCity(ctx, db, id, now); err != nil {
			return nil, fail
		}
		// Off sale: the plans on sale go off the same way as 「暂停销售」
		// (and come back only with a city, nodeconfig location gate).
		nc := &nodeconfig.Service{DB: db, Now: n.accounts.Now}
		offSale := "sales_paused"
		var ce *nodeconfig.Error
		switch err := nc.PauseSales(owner, id); {
		case err == nil:
		case errors.Is(err, nodeconfig.ErrNothingOnSale):
			offSale = "nothing_on_sale"
		case errors.As(err, &ce):
			offSale = "sales_refused"
		default:
			return nil, fail
		}
		if audit("node.location_cleared:"+id+":"+offSale+":"+reason) != nil {
			return nil, fail
		}
		return map[string]any{"instance_id": id, "state": "location_cleared", "off_sale": offSale}, nil
	case "set_test":
		on, ok := payload["test"].(bool)
		if len(payload) != 3 || !ok {
			return nil, nodeAdminInvalid()
		}
		changed, err := nodeplace.SetTest(ctx, db, id, on, "admin-plane:"+actor, reason, now)
		if err != nil {
			return nil, fail
		}
		state := map[bool]string{true: "test_on", false: "test_off"}[on]
		if changed && audit("node."+state+":"+id+":"+reason) != nil {
			return nil, fail
		}
		return map[string]any{"instance_id": id, "state": state, "changed": changed}, nil
	}
	return nil, nodeAdminInvalid()
}

// locationReport answers nodeadmin.location_report: every node whose
// listing names no city of the list (instance prefix and the stored
// texts), for an administrator to set with set_location.
func locationReport(ctx context.Context, db *sql.DB) map[string]any {
	rows := []any{}
	for _, m := range nodeplace.Report(ctx, db) {
		prefix := m.InstanceID
		if len(prefix) > 8 {
			prefix = prefix[:8]
		}
		rows = append(rows, map[string]any{"instance_id": m.InstanceID, "prefix": prefix, "country": m.Country, "city": m.City, "city_en": m.CityEn})
	}
	return map[string]any{"rows": rows}
}
