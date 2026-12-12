package seatcheckout

// manual_operator_pct.go — go-centre-107 (Kris 12-11): the operator's
// allowances are a percent of the node's upstream capacity, as on the
// sharer's 分配席位 (Desktop sends limits_pct): manualseats.share_grant takes
// limits_pct (fixed micro-USD limits only with legacy_usd), and
// manualseats.set_pct changes the percent of a seat in place (the plan
// edit of the admin console, nodeconfig.AdminSavePlan with percents). The
// seats in use on a node hold at most 100% per AI and window
// (nodeconfig.CheckPctRoom); a refusal says what is left.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"maps"
	"sort"
	"strconv"
	"strings"

	"openwises/platform/internal/nodeconfig"
)

// Operator refusals of the percent model.
const (
	codeUSDRetired  = "usd_limits_retired"  // limits (micro-USD) without legacy_usd
	codePctRequired = "limits_pct_required" // neither limits_pct nor legacy limits
	codePlanShared  = "plan_shared"         // set_pct: the seat's plan has other seats
)

// pctString reads a percent given as a JSON number or a string.
func pctString(v any) (string, bool) {
	switch x := v.(type) {
	case json.Number:
		return x.String(), true
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64), true
	case int:
		return strconv.Itoa(x), true
	case int64:
		return strconv.FormatInt(x, 10), true
	case string:
		return x, true
	}
	return "", false
}

// sharePct reads limits_pct {"all":n} / {"<agent>":n} /
// {"<agent>":{"5h":n,"week":n}} (0 < n <= 100) for the agents fams; "all"
// is every agent of fams, an agent key wins over "all".
func sharePct(v any, fams []string) (map[string]nodeconfig.PctWindow, bool) {
	m, ok := v.(map[string]any)
	if !ok || len(m) == 0 {
		return nil, false
	}
	in := map[string]bool{}
	for _, f := range fams {
		in[f] = true
	}
	parse := func(x any) (float64, bool) {
		s, ok := pctString(x)
		if !ok {
			return 0, false
		}
		p, given, err := nodeconfig.ParsePct(s)
		return p, err == nil && given
	}
	out := map[string]nodeconfig.PctWindow{}
	if a, ok := m["all"]; ok {
		p, ok := parse(a)
		if !ok {
			return nil, false
		}
		for _, f := range fams {
			out[f] = nodeconfig.PctWindow{H5: p, Week: p}
		}
	}
	for k, x := range m {
		if k == "all" {
			continue
		}
		if !in[k] {
			return nil, false
		}
		if wm, ok := x.(map[string]any); ok {
			if len(wm) == 0 {
				return nil, false
			}
			w := out[k]
			for wk, wv := range wm {
				p, ok := parse(wv)
				if !ok {
					return nil, false
				}
				switch wk {
				case "5h", "h5":
					w.H5 = p
				case "week":
					w.Week = p
				default:
					return nil, false
				}
			}
			out[k] = w
			continue
		}
		p, ok := parse(x)
		if !ok {
			return nil, false
		}
		out[k] = nodeconfig.PctWindow{H5: p, Week: p}
	}
	return out, len(out) > 0
}

// noH5 drops the 5-hour percent on a node whose policy has no 5-hour
// limit (node_policy no_h5: the node sets the 5-hour share to the weekly
// share), so the centre never stores or counts a 5-hour cap there
// (go-centre-110).
func (m ManualManager) noH5(iid string, pct map[string]nodeconfig.PctWindow) bool {
	if !m.NodeConfig.NodePolicyOf(iid).NoH5Limit {
		return false
	}
	for f, w := range pct {
		w.H5 = 0
		pct[f] = w
	}
	return true
}

// pctBelowUsed is the first agent and window where a seat has already
// used more of the current window than the new percent gives it (usage
// as the node reports it, percent of the old allowance; go-centre-110).
func pctBelowUsed(old, nw map[string]nodeconfig.PctWindow, usage map[string]nodeconfig.UsagePct, noH5 bool) map[string]any {
	for _, f := range nodeconfig.Families {
		n, ok := nw[f]
		u, ok2 := usage[f]
		if !ok || !ok2 {
			continue
		}
		o := old[f]
		for _, c := range []struct {
			win              string
			old, new, usedOf float64
		}{{"week", o.Week, n.Week, float64(u.Week)}, {"5h", o.H5, n.H5, float64(u.H5)}} {
			if c.win == "5h" && noH5 {
				continue
			}
			used := c.old * c.usedOf / 100
			if c.old > 0 && c.new > 0 && used >= c.new {
				return map[string]any{"ai": f, "window": c.win, "used_pct": nodeconfig.FormatPct(float64(int64(used*10+0.5)) / 10), "asked_pct": nodeconfig.FormatPct(c.new)}
			}
		}
	}
	return nil
}

// pctWire is a percent map for the reply ({"claude":{"5h":"80","week":"80"}}).
func pctWire(p map[string]nodeconfig.PctWindow) map[string]any {
	out := map[string]any{}
	for f, w := range p {
		out[f] = map[string]any{"5h": nodeconfig.FormatPct(w.H5), "week": nodeconfig.FormatPct(w.Week)}
	}
	return out
}

// pctRefusal turns a room refusal into the operator's reply.
func pctRefusal(err error) (map[string]any, bool) {
	var over *nodeconfig.PctOver
	if !errors.As(err, &over) {
		return nil, false
	}
	held := []any{}
	for _, h := range over.Held {
		held = append(held, map[string]any{"plan_name": h.Name, "ref": h.Ref, "seats": strconv.FormatInt(h.Seats, 10), "pct_per_seat": nodeconfig.FormatPct(h.Pct)})
	}
	return map[string]any{"error": "pct_over", "ai": over.Family, "window": over.Window,
		"used_pct": nodeconfig.FormatPct(over.Used), "left_pct": nodeconfig.FormatPct(over.Left), "asked_pct": nodeconfig.FormatPct(over.Asked), "held_by": held}, true
}

// samePct reports whether two percent maps are equal.
func samePct(a, b map[string]nodeconfig.PctWindow) bool {
	if len(a) != len(b) {
		return false
	}
	for f, w := range a {
		if b[f] != w {
			return false
		}
	}
	return true
}

// manualSeatPlan is the node and plan name of a live or waiting manual seat.
func (s *Service) manualSeatPlan(seat string) (string, string) {
	if !ValidOrderRef(seat) {
		return "", ""
	}
	var instance, plan string
	_ = s.Run(false, func(c *sql.Conn) error {
		ctx := context.Background()
		err := c.QueryRowContext(ctx, `SELECT o.instance_id,o.plan_name FROM seat_orders o JOIN seat_manual m ON m.seat_ref=o.order_ref
WHERE o.order_ref=? AND o.mode=?`, seat, ModeManual).Scan(&instance, &plan)
		if errors.Is(err, sql.ErrNoRows) {
			err = c.QueryRowContext(ctx, `SELECT instance_id,plan_name FROM seat_manual_pending WHERE seat_ref=? AND state='waiting'`, seat).Scan(&instance, &plan)
		}
		return err
	})
	return instance, plan
}

// operatorSetPct serves manualseats.set_pct:
//
//	{seat, limits_pct} or {seats:[{seat, limits_pct}, ...]} (one node; the
//	whole batch is checked together, so seats can trade percent)
//	-> {ok, instance_id, changes:[{seat, plan_name, ref, limits_pct}], unknown?}
//
// The seat keeps its ref, dates and plan; the plan's percent is changed in
// place (the node picks it up at its next sync). Refused with plan_shared
// when another seat uses the same plan.
func (m ManualManager) operatorSetPct(ctx context.Context, s *Service, payload map[string]any, name, reason string) (map[string]any, error) {
	return m.setPct(ctx, s, payload, OperatorActorPrefix+name+": "+reason)
}

// setPct is set_pct for any audited actor (the operator above; the node
// owner through OwnerSetSeatPct, owner_backoffice.go).
func (m ManualManager) setPct(ctx context.Context, s *Service, payload map[string]any, auditActor string) (map[string]any, error) {
	if m.NodeConfig == nil {
		return nil, errManualRequest
	}
	type item struct {
		seat string
		pct  any
	}
	var items []item
	force := false
	if v, ok := payload["force"]; ok {
		b, ok := v.(bool)
		if !ok {
			return nil, errManualRequest
		}
		force = b
		payload = maps.Clone(payload)
		delete(payload, "force")
	}
	switch {
	case len(payload) == 2 && payload["seat"] != nil && payload["limits_pct"] != nil:
		seat, ok := payload["seat"].(string)
		if !ok {
			return nil, errManualRequest
		}
		items = append(items, item{seat, payload["limits_pct"]})
	case len(payload) == 1 && payload["seats"] != nil:
		list, ok := payload["seats"].([]any)
		if !ok || len(list) == 0 || len(list) > 50 {
			return nil, errManualRequest
		}
		for _, x := range list {
			e, ok := x.(map[string]any)
			seat, ok2 := e["seat"].(string)
			if !ok || !ok2 || len(e) != 2 || e["limits_pct"] == nil {
				return nil, errManualRequest
			}
			items = append(items, item{seat, e["limits_pct"]})
		}
	default:
		return nil, errManualRequest
	}
	type change struct {
		seat string
		plan nodeconfig.Plan
		pct  map[string]nodeconfig.PctWindow
	}
	var iid, owner string
	var st *nodeconfig.State
	var changes []change
	skip, seen := map[string]bool{}, map[string]bool{}
	for _, it := range items {
		node, planName := s.manualSeatPlan(it.seat)
		if node == "" || seen[it.seat] {
			return map[string]any{"error": ErrManualUnknown.Code, "seat": it.seat}, nil
		}
		seen[it.seat] = true
		if iid == "" {
			iid = node
			owner = m.NodeConfig.BoundOwner(iid)
			if owner == "" {
				return map[string]any{"error": ErrManualNode.Code}, nil
			}
			var err error
			if st, err = m.NodeConfig.Load(owner, iid); err != nil || st == nil {
				return map[string]any{"error": ErrManualNode.Code}, nil
			}
		} else if node != iid {
			return nil, errManualRequest
		}
		var plan *nodeconfig.Plan
		for i := range st.Plans {
			if strings.EqualFold(strings.TrimSpace(st.Plans[i].Name), strings.TrimSpace(planName)) {
				plan = &st.Plans[i]
			}
		}
		if plan == nil {
			return map[string]any{"error": "share_" + nodeconfig.ErrNoPlan.Code, "seat": it.seat}, nil
		}
		if skip[plan.Ref] {
			return map[string]any{"error": codePlanShared, "seat": it.seat, "plan_name": plan.Name}, nil
		}
		uses, err := m.NodeConfig.PlanUses(owner, iid, []nodeconfig.Plan{*plan})
		if err != nil {
			return nil, err
		}
		if u := uses[plan.Ref]; !plan.AssignOnly() || u.Platform+u.Local+u.Pending > 1 {
			return map[string]any{"error": codePlanShared, "seat": it.seat, "plan_name": plan.Name,
				"seats_on_plan": strconv.FormatInt(u.Platform+u.Local+u.Pending, 10)}, nil
		}
		pct, ok := sharePct(it.pct, nodeconfig.PlanFamilies(*plan))
		if !ok {
			return map[string]any{"error": "share_" + nodeconfig.ErrLimit.Code, "seat": it.seat}, nil
		}
		noH5 := m.noH5(iid, pct)
		if !force {
			// Never cut a seat below what it already used in the current
			// window without saying so: force:true to do it anyway.
			old := m.NodeConfig.PlanPctNow(iid, *plan)
			if below := pctBelowUsed(old, pct, m.NodeConfig.SeatUsageOf([]string{it.seat})[it.seat], noH5); below != nil {
				below["error"], below["seat"] = "pct_below_used", it.seat
				return below, nil
			}
		}
		skip[plan.Ref] = true
		changes = append(changes, change{it.seat, *plan, pct})
	}
	add := map[string]nodeconfig.PctWindow{}
	for _, c := range changes {
		for f, w := range c.pct {
			x := add[f]
			x.H5 += w.H5
			x.Week += w.Week
			add[f] = x
		}
	}
	if err := m.NodeConfig.CheckPctRoom(iid, skip, add); err != nil {
		if out, ok := pctRefusal(err); ok {
			return out, nil
		}
		return nil, err
	}
	out := []any{}
	unknownSet := map[string]bool{}
	for _, c := range changes {
		ref, unknown, err := m.NodeConfig.AdminSavePlan(iid, c.plan, c.pct)
		var ne *nodeconfig.Error
		switch {
		case errors.As(err, &ne):
			return map[string]any{"error": "share_" + ne.Code, "seat": c.seat}, nil
		case err != nil:
			return nil, err
		}
		for _, u := range unknown {
			unknownSet[u] = true
		}
		var tags []string
		for f, w := range c.pct {
			tags = append(tags, f+"="+nodeconfig.FormatPct(w.H5)+"/"+nodeconfig.FormatPct(w.Week))
		}
		sort.Strings(tags)
		if _, err := m.DB.ExecContext(ctx, `INSERT INTO auth_audit(actor,action,at) VALUES(?,?,?)`, auditActor,
			"manualseats.set_pct:"+iid+":"+c.seat+":"+ref+":"+strings.Join(tags, ","), s.Now()); err != nil {
			return nil, err
		}
		out = append(out, map[string]any{"seat": c.seat, "plan_name": c.plan.Name, "ref": ref, "limits_pct": pctWire(c.pct)})
	}
	res := map[string]any{"ok": true, "instance_id": iid, "changes": out}
	if len(unknownSet) > 0 {
		var u []string
		for f := range unknownSet {
			u = append(u, f)
		}
		sort.Strings(u)
		res["unknown"] = u
	}
	return res, nil
}

// operatorPlanGate serves manualseats.plan_gate {"instance_id",
// "ref":"np_…" | "offer":"<id>", "gate":"on"|"off"} (go-centre-108): marks a node plan as a gate/test plan
// (our own CI seats), left out of the 100% sum. Audited.
func (m ManualManager) operatorPlanGate(ctx context.Context, s *Service, payload map[string]any, name, reason string) (map[string]any, error) {
	if m.NodeConfig == nil || !keysOnly(payload, "instance_id", "offer", "ref", "gate") || len(payload) != 3 {
		return nil, errManualRequest
	}
	pref := strArg(payload, "ref")
	if o := strArg(payload, "offer"); strings.HasPrefix(o, "np_") {
		pref = o // a plan ref given as offer
	}
	gate := strArg(payload, "gate")
	if gate != "on" && gate != "off" {
		return nil, errManualRequest
	}
	id, owner := s.manualNodeOwner(strArg(payload, "instance_id"))
	if id == "" || owner == "" {
		return map[string]any{"error": nodeconfig.ErrNotOwner.Code}, nil
	}
	actor := OperatorActorPrefix + name + ": " + reason
	ref, plan, err := m.NodeConfig.SetPlanGate(id, pref, intArg(payload, "offer"), gate == "on", actor)
	var ne *nodeconfig.Error
	switch {
	case errors.As(err, &ne):
		return map[string]any{"error": ne.Code, "instance_id": id}, nil
	case err != nil:
		return nil, err
	}
	if _, err := m.DB.ExecContext(ctx, `INSERT INTO auth_audit(actor,action,at) VALUES(?,?,?)`, actor, "manualseats.plan_gate:"+id+":"+ref+":"+gate, s.Now()); err != nil {
		return nil, err
	}
	return map[string]any{"ok": true, "instance_id": id, "ref": ref, "plan_name": plan, "gate": gate}, nil
}

// operatorSetUSD serves manualseats.set_usd {"seat","limits":{claude|codex:
// {h5,week}} micro-USD} (go-centre-110): an explicit, audited emergency
// override of a seat's allowance in dollars, in place (seat ref, dates and
// plan kept). The plan's percent row is removed, so the node takes the
// dollars as they are. Same rules as set_pct: only a seat alone on an
// assign-only plan.
func (m ManualManager) operatorSetUSD(ctx context.Context, s *Service, payload map[string]any, name, reason string) (map[string]any, error) {
	seat, ok := payload["seat"].(string)
	if m.NodeConfig == nil || len(payload) != 2 || !ok || payload["limits"] == nil {
		return nil, errManualRequest
	}
	limits, ok := shareLimits(payload["limits"])
	if !ok || len(limits) == 0 {
		return map[string]any{"error": "share_" + nodeconfig.ErrLimit.Code}, nil
	}
	iid, planName := s.manualSeatPlan(seat)
	if iid == "" {
		return map[string]any{"error": ErrManualUnknown.Code, "seat": seat}, nil
	}
	owner := m.NodeConfig.BoundOwner(iid)
	if owner == "" {
		return map[string]any{"error": ErrManualNode.Code}, nil
	}
	st, err := m.NodeConfig.Load(owner, iid)
	if err != nil || st == nil {
		return map[string]any{"error": ErrManualNode.Code}, nil
	}
	var plan *nodeconfig.Plan
	for i := range st.Plans {
		if strings.EqualFold(strings.TrimSpace(st.Plans[i].Name), strings.TrimSpace(planName)) {
			plan = &st.Plans[i]
		}
	}
	if plan == nil {
		return map[string]any{"error": "share_" + nodeconfig.ErrNoPlan.Code, "seat": seat}, nil
	}
	uses, err := m.NodeConfig.PlanUses(owner, iid, []nodeconfig.Plan{*plan})
	if err != nil {
		return nil, err
	}
	if u := uses[plan.Ref]; !plan.AssignOnly() || u.Platform+u.Local+u.Pending > 1 {
		return map[string]any{"error": codePlanShared, "seat": seat, "plan_name": plan.Name,
			"seats_on_plan": strconv.FormatInt(u.Platform+u.Local+u.Pending, 10)}, nil
	}
	for f := range limits {
		ok := false
		for _, pf := range nodeconfig.PlanFamilies(*plan) {
			ok = ok || pf == f
		}
		if !ok {
			return map[string]any{"error": "share_" + nodeconfig.ErrLimit.Code, "seat": seat}, nil
		}
	}
	if err := m.NodeConfig.SavePlanPct(owner, iid, plan.Ref, nil); err != nil {
		return nil, err
	}
	p := *plan
	p.Limits = limits
	if err := m.NodeConfig.SavePlan(owner, iid, p); err != nil {
		var ne *nodeconfig.Error
		if errors.As(err, &ne) {
			return map[string]any{"error": "share_" + ne.Code, "seat": seat}, nil
		}
		return nil, err
	}
	var tags []string
	wire := map[string]any{}
	for f, w := range limits {
		tags = append(tags, f+"="+strconv.FormatInt(w.H5, 10)+"/"+strconv.FormatInt(w.Week, 10))
		wire[f] = map[string]any{"h5": strconv.FormatInt(w.H5, 10), "week": strconv.FormatInt(w.Week, 10)}
	}
	sort.Strings(tags)
	if _, err := m.DB.ExecContext(ctx, `INSERT INTO auth_audit(actor,action,at) VALUES(?,?,?)`, OperatorActorPrefix+name+": "+reason,
		"manualseats.set_usd:"+iid+":"+seat+":"+plan.Ref+":"+strings.Join(tags, ","), s.Now()); err != nil {
		return nil, err
	}
	return map[string]any{"ok": true, "instance_id": iid, "seat": seat, "plan_name": plan.Name, "ref": plan.Ref, "limits": wire}, nil
}

// usdMicros reads whole dollars ("1300", "1300.5") as micro-USD; "" or "0" = 0.
func usdMicros(v string) (int64, bool) {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0, true
	}
	f, err := strconv.ParseFloat(v, 64)
	if err != nil || f < 0 || f > 1e7 || f != f {
		return 0, false
	}
	return int64(f*1e6 + 0.5), true
}

// operatorCapacityPin serves manualseats.capacity_pin {"instance_id","ai",
// "week":"<USD>","h5":"<USD>"?} (go-centre-111): pins the node's real
// capacity for one AI (week 0 / h5 0 = that window from the tier table;
// both 0 clears the pin). Never below the tier table. Audited.
func (m ManualManager) operatorCapacityPin(ctx context.Context, s *Service, payload map[string]any, name, reason string) (map[string]any, error) {
	force := false
	if v, ok := payload["force"]; ok {
		b, ok := v.(bool)
		if !ok {
			return nil, errManualRequest
		}
		force = b
		payload = maps.Clone(payload)
		delete(payload, "force")
	}
	if m.NodeConfig == nil || !keysOnly(payload, "instance_id", "ai", "week", "h5") || strArg(payload, "week") == "" {
		return nil, errManualRequest
	}
	week, ok1 := usdMicros(strArg(payload, "week"))
	h5, ok2 := usdMicros(strArg(payload, "h5"))
	if !ok1 || !ok2 {
		return map[string]any{"error": nodeconfig.ErrLimit.Code}, nil
	}
	id, owner := s.manualNodeOwner(strArg(payload, "instance_id"))
	if id == "" || owner == "" {
		return map[string]any{"error": nodeconfig.ErrNotOwner.Code}, nil
	}
	actor := OperatorActorPrefix + name + ": " + reason
	ai := strings.ToLower(strings.TrimSpace(strArg(payload, "ai")))
	// go-centre-112 (review F2): a lower or cleared pin must not leave a
	// percent seat below what it already used this week, unless force.
	if !force {
		if cut := m.NodeConfig.PinCutCheck(id, ai, nodeconfig.Window{H5: h5, Week: week}); cut != nil {
			_, _ = m.DB.ExecContext(ctx, `INSERT INTO auth_audit(actor,action,at) VALUES(?,?,?)`, actor,
				"manualseats.capacity_pin:"+id+":"+ai+":refused_below_used:"+cut.Seat, s.Now())
			return map[string]any{"error": "pct_below_used", "seat": cut.Seat, "ai": ai, "window": "week",
				"used_usd": nodeconfig.Dollars(cut.UsedUSD), "new_usd": nodeconfig.Dollars(cut.NewUSD)}, nil
		}
	}
	if err := m.NodeConfig.SetCapacityPin(id, ai, nodeconfig.Window{H5: h5, Week: week}, actor); err != nil {
		var ne *nodeconfig.Error
		if errors.As(err, &ne) {
			return map[string]any{"error": ne.Code}, nil
		}
		return nil, err
	}
	if _, err := m.DB.ExecContext(ctx, `INSERT INTO auth_audit(actor,action,at) VALUES(?,?,?)`, actor,
		"manualseats.capacity_pin:"+id+":"+ai+":"+strconv.FormatInt(h5, 10)+"/"+strconv.FormatInt(week, 10), s.Now()); err != nil {
		return nil, err
	}
	return m.operatorCapacity(s, map[string]any{"instance_id": id})
}

// operatorCapacity serves manualseats.capacity {"instance_id"} (read):
// per AI the tier-table capacity, the pin, the capacity in force and the
// measured weekly estimate (USD strings).
func (m ManualManager) operatorCapacity(s *Service, payload map[string]any) (map[string]any, error) {
	if m.NodeConfig == nil || !keysOnly(payload, "instance_id") {
		return nil, errManualRequest
	}
	id, owner := s.manualNodeOwner(strArg(payload, "instance_id"))
	if id == "" || owner == "" {
		return map[string]any{"error": nodeconfig.ErrNotOwner.Code}, nil
	}
	tier, pins, eff := m.NodeConfig.TierCapacity(id), m.NodeConfig.CapacityPins(id), m.NodeConfig.FamilyCapacity(id)
	srcs := m.NodeConfig.CapacitySources(id)
	w := func(x nodeconfig.Window) map[string]any {
		return map[string]any{"h5": nodeconfig.Dollars(x.H5), "week": nodeconfig.Dollars(x.Week)}
	}
	out := map[string]any{}
	for _, f := range nodeconfig.Families {
		e := map[string]any{"tier": w(tier[f]), "in_force": w(eff[f]),
			"measured_week": nodeconfig.Dollars(m.NodeConfig.MeasuredWeek(id, f))}
		if p, ok := pins[f]; ok {
			e["pin"] = w(p)
		}
		if src, ok := srcs[f]; ok {
			e["source"] = src.Source // go-centre-114: pin | measured | table
		}
		out[f] = e
	}
	return map[string]any{"instance_id": id, "capacity": out}, nil
}

// operatorPins serves manualseats.pins {} (read, go-centre-112 review F1):
// every pinned node with its percent seats and, per seat, the set_usd
// payload that keeps its current dollars. switch.sh --rollback runs it
// and refuses to go below go-centre-111 while any pin exists.
func (m ManualManager) operatorPins(s *Service, payload map[string]any) (map[string]any, error) {
	if m.NodeConfig == nil || len(payload) != 0 {
		return nil, errManualRequest
	}
	out := []any{}
	for iid, fams := range m.NodeConfig.PinnedNodes() {
		owner := m.NodeConfig.BoundOwner(iid)
		var seats []any
		if owner != "" {
			if st, err := m.NodeConfig.Load(owner, iid); err == nil {
				stored := m.NodeConfig.PlanPct(iid)
				for _, p := range st.Plans {
					if len(stored[p.Ref]) == 0 {
						continue
					}
					var refs []string
					_ = s.Run(false, func(c *sql.Conn) error {
						rows, err := c.QueryContext(context.Background(), `SELECT o.order_ref FROM seat_orders o JOIN seat_subscriptions x ON x.seat_ref=o.order_ref
WHERE o.instance_id=? AND o.plan_name=? AND x.revoked_at=0`, iid, p.Name)
						if err != nil {
							return err
						}
						defer rows.Close()
						for rows.Next() {
							var r string
							if rows.Scan(&r) == nil {
								refs = append(refs, r)
							}
						}
						return nil
					})
					lim := map[string]any{}
					for f, w := range p.Limits {
						if _, pinned := fams[f]; pinned {
							lim[f] = map[string]any{"h5": w.H5, "week": w.Week}
						}
					}
					for _, r := range refs {
						seats = append(seats, map[string]any{"seat": r, "plan_name": p.Name, "set_usd": map[string]any{"seat": r, "limits": lim}})
					}
				}
			}
		}
		pins := map[string]any{}
		for f, w := range fams {
			pins[f] = map[string]any{"h5": nodeconfig.Dollars(w.H5), "week": nodeconfig.Dollars(w.Week)}
		}
		out = append(out, map[string]any{"instance_id": iid, "pins": pins, "percent_seats": seats})
	}
	return map[string]any{"pinned": out}, nil
}
