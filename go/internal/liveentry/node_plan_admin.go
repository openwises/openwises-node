package liveentry

// node_plan_admin.go (c92a nodeadmin.plan_list / plan_save /
// plan_archive): an administrator manages any node's plans directly with
// centre 90's plan functions, under the node's bound owner. Allowances are
// a percent of the node capacity per agent, keyed by agent (family) id and
// iterated from nodeconfig.Families; the capacity goes back only for the
// grey dollar hint. Every write is audited; archive needs a fresh step-up
// and is refused while the plan is used (the page offers
// 「先结束这些席位再归档」).

import (
	"context"
	"errors"
	"strings"

	"openwises/platform/internal/adminpages"
	"openwises/platform/internal/nodeconfig"
	"openwises/platform/internal/portal"
)

func (n nodeAdmin) planOp(ctx context.Context, op, id string, payload map[string]any, actor string) (map[string]any, error) {
	db := n.accounts.DB()
	nc := &nodeconfig.Service{DB: db, Now: n.accounts.Now}
	fail := adminpages.RuntimeErr("Node management unavailable")
	str := func(k string) (string, bool) { s, ok := payload[k].(string); return s, ok && len(s) <= 400 }
	num := func(k string) (int64, bool) { return payloadInt64(payload[k]) }
	refused := func(err error) (map[string]any, error) {
		var ce *nodeconfig.Error
		if errors.As(err, &ce) {
			return map[string]any{"instance_id": id, "state": "refused", "code": ce.Code, "zh": ce.Zh, "en": ce.En}, nil
		}
		return nil, fail
	}
	audit := func(action, reason string) error {
		_, err := db.ExecContext(ctx, `INSERT INTO auth_audit(actor,action,at) VALUES(?,?,?)`, "admin-plane:"+actor+": "+reason, action, n.accounts.Now())
		return err
	}
	switch op {
	case "plan_list":
		if len(payload) != 1 {
			return nil, nodeAdminInvalid()
		}
		plans, err := nc.AdminPlans(id)
		if err != nil {
			return refused(err)
		}
		pcts := nc.PlanPct(id)
		owner := nc.BoundOwner(id)
		uses, _ := nc.PlanUses(owner, id, plans)
		list := []any{}
		for _, p := range plans {
			pm := map[string]any{}
			for f, w := range pcts[p.Ref] {
				pm[f] = map[string]any{"h5": w.H5, "week": w.Week}
			}
			u := uses[p.Ref]
			list = append(list, map[string]any{"ref": p.Ref, "name": p.Name, "ai_category": p.AICategory, "seats": p.Seats, "price_minor": p.PriceMinor,
				"currency": p.Currency, "period": p.Period, "enabled": p.Enabled, "max_seats_total": p.MaxSeatsTotal, "pct": pm,
				"use_platform": u.Platform, "use_local": u.Local, "use_pending": u.Pending})
		}
		fams := []any{}
		capacity := map[string]any{}
		for f, w := range nc.FamilyCapacity(id) {
			capacity[f] = map[string]any{"h5": w.H5, "week": w.Week}
		}
		for _, f := range nodeconfig.Families {
			fams = append(fams, f)
		}
		return map[string]any{"instance_id": id, "plans": list, "families": fams, "capacity": capacity}, nil
	case "plan_save":
		ref, ok1 := str("ref")
		name, ok2 := str("name")
		cat, ok3 := str("ai_category")
		cur, ok4 := str("currency")
		period, ok5 := str("period")
		reason, ok6 := str("reason")
		seats, ok7 := num("seats")
		price, ok8 := num("price_minor")
		mx, ok9 := num("max_seats_total")
		enabled, ok10 := payload["enabled"].(bool)
		raw, hasPct := payload["pct"]
		want := 11
		if hasPct {
			want = 12
		}
		reason = strings.TrimSpace(reason)
		if len(payload) != want || !(ok1 && ok2 && ok3 && ok4 && ok5 && ok6 && ok7 && ok8 && ok9 && ok10) || reason == "" {
			return nil, nodeAdminInvalid()
		}
		var pct map[string]nodeconfig.PctWindow
		if hasPct && raw != nil {
			m, ok := raw.(map[string]any)
			if !ok {
				return nil, nodeAdminInvalid()
			}
			pct = map[string]nodeconfig.PctWindow{}
			known := map[string]bool{}
			for _, f := range nodeconfig.Families {
				known[f] = true
			}
			for f, v := range m {
				w, ok := v.(map[string]any)
				h5, okA := w["h5"].(float64)
				wk, okB := w["week"].(float64)
				if !ok || !known[f] || !okA || !okB || h5 < 0 || h5 > 100 || wk < 0 || wk > 100 {
					return refused(nodeconfig.ErrLimit)
				}
				pct[f] = nodeconfig.PctWindow{H5: h5, Week: wk}
			}
		}
		saved, unknown, err := nc.AdminSavePlan(id, nodeconfig.Plan{Ref: ref, Name: name, AICategory: cat, Seats: seats, PriceMinor: price, Currency: cur, Period: period,
			Enabled: enabled, MaxSeatsTotal: mx}, pct)
		if err != nil {
			return refused(err)
		}
		if err := audit("nodeadmin.plan_save:"+id+":"+saved, reason); err != nil {
			return nil, fail
		}
		u := []any{}
		for _, f := range unknown {
			u = append(u, f)
		}
		return map[string]any{"instance_id": id, "state": "saved", "ref": saved, "unknown": u}, nil
	case "plan_archive":
		ref, ok1 := str("ref")
		reason, ok2 := str("reason")
		at, ok3 := num("step_up_at")
		reason = strings.TrimSpace(reason)
		if len(payload) != 4 || !ok1 || !ok2 || !ok3 || reason == "" {
			return nil, nodeAdminInvalid()
		}
		now := n.accounts.Now()
		if at <= 0 || at > now+60 || now-at > portal.AdminStepUpAge {
			return map[string]any{"instance_id": id, "state": "step_up_required"}, nil
		}
		use, err := nc.AdminArchivePlan(id, ref)
		if errors.Is(err, nodeconfig.ErrPlanInUse) {
			return map[string]any{"instance_id": id, "state": "in_use", "ref": ref, "use_platform": use.Platform, "use_local": use.Local, "use_pending": use.Pending}, nil
		}
		if err != nil {
			return refused(err)
		}
		if err := audit("nodeadmin.plan_archive:"+id+":"+ref, reason); err != nil {
			return nil, fail
		}
		return map[string]any{"instance_id": id, "state": "archived", "ref": ref}, nil
	}
	return nil, nodeAdminInvalid()
}
