package seatcheckout

// manual_operator.go — go-centre-89 (Kris 2026-12-06): the ow-adminop
// operator tool may grant, extend and revoke manual seats and create an
// assign-only share + grant (manualseats.share_grant, the site's 新建份额 /
// GrantManualPlan), only on Kris's explicit order and always audited.
//
// The channel actor is "operator-<name>: <reason>" (adminop.Actor); the
// reason must not be empty. The seat's actor is "operator:<name>" and the
// reason is appended to its note, so seat_manual, seat_manual_log and
// auth_audit all carry both. The operator acts as the node's owner would:
// the owner checks (node active and bound, owner verified and not
// restricted, verified customer e-mail, plan rules, node capacity) all
// apply; no over-limit grant.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"math"
	"strconv"
	"strings"
	"unicode/utf8"

	"openwises/platform/internal/nodeconfig"
)

// operatorOps are the manualseats operations an operator may run.
var operatorOps = map[string]bool{"list": true, "lookup": true, "nodes": true, "plans": true,
	"grant": true, "extend": true, "revoke": true, "share_grant": true, "plan_delete": true, "set_pct": true, "plan_gate": true, "set_usd": true, "capacity_pin": true, "capacity": true, "pins": true}

// operatorPlanDelete deletes a node plan by its offer id
// (manualseats.plan_delete {"instance_id","offer"}, go-centre-104): the
// admin console's plan delete (nodeconfig.AdminArchivePlan, the owner's
// DeletePlan path and node sync), refused with plan_in_use while any
// active or pending seat or live subscription uses the plan. Audited as
// "operator:<name>: <reason>".
func (m ManualManager) operatorPlanDelete(ctx context.Context, s *Service, payload map[string]any, name, reason string) (map[string]any, error) {
	if m.NodeConfig == nil || !keysOnly(payload, "instance_id", "offer") {
		return nil, errManualRequest
	}
	offer := intArg(payload, "offer")
	id, owner := s.manualNodeOwner(strArg(payload, "instance_id"))
	if id == "" || owner == "" {
		return map[string]any{"error": nodeconfig.ErrNotOwner.Code}, nil
	}
	ref, use, err := m.NodeConfig.AdminDeletePlanByOffer(id, offer)
	if err != nil {
		var ce *nodeconfig.Error
		if !errors.As(err, &ce) {
			return nil, err
		}
		out := map[string]any{"error": ce.Code, "instance_id": id}
		if ce == nodeconfig.ErrPlanInUse {
			out["ref"] = ref
			out["use_platform"], out["use_local"], out["use_pending"] = strconv.FormatInt(use.Platform, 10), strconv.FormatInt(use.Local, 10), strconv.FormatInt(use.Pending, 10)
		}
		return out, nil
	}
	if _, err := m.DB.ExecContext(ctx, `INSERT INTO auth_audit(actor,action,at) VALUES(?,?,?)`, "operator:"+name+": "+reason, "manualseats.plan_delete:"+id+":"+ref, s.Now()); err != nil {
		return nil, err
	}
	return map[string]any{"ok": true, "instance_id": id, "ref": ref}, nil
}

// operatorNote appends "[operator <name>: <reason>]" to the note.
func operatorNote(note, name, reason string) (string, bool) {
	tag := "[operator " + name + ": " + strings.TrimSpace(reason) + "]"
	note = strings.TrimSpace(note)
	if note != "" {
		note += " " + tag
	} else {
		note = tag
	}
	return note, manualNote(note)
}

// manualNodeOwner resolves a node (id or hostname) and its bound owner
// ("" when unknown).
func (s *Service) manualNodeOwner(node string) (string, string) {
	id := s.resolve(node)
	var owner string
	_ = s.Run(false, func(c *sql.Conn) error {
		o, err := nodeOwner(context.Background(), c, id)
		owner = o
		return err
	})
	return id, owner
}

// manualSeatOwner is the bound owner of a manual seat's node ("" = none).
func (s *Service) manualSeatOwner(seat string) string {
	if !ValidOrderRef(seat) {
		return ""
	}
	var owner string
	_ = s.Run(false, func(c *sql.Conn) error {
		ctx := context.Background()
		var instance string
		if err := c.QueryRowContext(ctx, `SELECT instance_id FROM seat_manual WHERE seat_ref=?`, seat).Scan(&instance); err != nil {
			return err
		}
		o, err := nodeOwner(ctx, c, instance)
		owner = o
		return err
	})
	return owner
}

// numArg reads a whole number given as a JSON number or a digit string.
func numArg(v any) (int64, bool) {
	switch x := v.(type) {
	case json.Number:
		n, err := strconv.ParseInt(x.String(), 10, 64)
		return n, err == nil
	case float64:
		if x != math.Trunc(x) || math.Abs(x) > 1<<53 {
			return 0, false
		}
		return int64(x), true
	case int:
		return int64(x), true
	case int64:
		return x, true
	case string:
		n, err := strconv.ParseInt(strings.TrimSpace(x), 10, 64)
		return n, err == nil
	}
	return 0, false
}

// shareAI maps share_ai (claude|codex|both) to the plan's AI category.
func shareAI(v string) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "claude":
		return "Claude"
	case "codex":
		return "Codex"
	case "both":
		return "Claude · Codex"
	}
	return ""
}

// shareLimits reads {"claude":{"h5":micro,"week":micro},"codex":{...}}
// (micro-USD per seat, the plan's own unit).
func shareLimits(v any) (nodeconfig.Limits, bool) {
	l := nodeconfig.Limits{}
	if v == nil {
		return l, true
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, false
	}
	for fam, wv := range m {
		if fam != "claude" && fam != "codex" {
			return nil, false
		}
		wm, ok := wv.(map[string]any)
		if !ok || len(wm) == 0 {
			return nil, false
		}
		var w nodeconfig.Window
		for k, x := range wm {
			n, ok := numArg(x)
			if !ok || n <= 0 {
				return nil, false
			}
			switch k {
			case "h5":
				w.H5 = n
			case "week":
				w.Week = n
			default:
				return nil, false
			}
		}
		l[fam] = w
	}
	return l, true
}

// operatorShareGrant serves manualseats.share_grant:
//
//	{instance_id, email, share_name, share_ai claude|codex|both,
//	 limits_pct{all|claude|codex: n | {5h,week}} percent of the node
//	 capacity (go-centre-107; legacy: limits{claude|codex:{h5,week}}
//	 micro-USD only with legacy_usd:true), months 1..12 | end (unix s),
//	 start? (unix s, default now), note?}
//	-> {seat, status active|pending, instance_id, plan_name, start, end, plan_reused}
func (m ManualManager) operatorShareGrant(s *Service, payload map[string]any, actor, name, reason string) (map[string]any, error) {
	allowed := map[string]bool{"instance_id": true, "email": true, "share_name": true, "share_ai": true, "limits": true,
		"limits_pct": true, "legacy_usd": true, "months": true, "end": true, "start": true, "note": true}
	for k := range payload {
		if !allowed[k] {
			return nil, errManualRequest
		}
	}
	if m.NodeConfig == nil {
		return nil, errManualRequest
	}
	str := func(k string) (string, bool) {
		v, ok := payload[k]
		if !ok {
			return "", true
		}
		x, ok := v.(string)
		return x, ok
	}
	node, ok1 := str("instance_id")
	email, ok2 := str("email")
	plan, ok3 := str("share_name")
	ai, ok4 := str("share_ai")
	note, ok5 := str("note")
	plan = strings.TrimSpace(plan)
	cat := shareAI(ai)
	if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 || plan == "" || utf8.RuneCountInString(plan) > 80 || cat == "" {
		return nil, errManualRequest
	}
	// go-centre-107: allowances are a percent of the node capacity;
	// fixed micro-USD limits only with an explicit legacy_usd:true.
	legacy := false
	if v, ok := payload["legacy_usd"]; ok {
		b, ok := v.(bool)
		if !ok {
			return nil, errManualRequest
		}
		legacy = b
	}
	_, hasLimits := payload["limits"]
	_, hasPct := payload["limits_pct"]
	switch {
	case hasLimits && hasPct, hasPct && legacy:
		return nil, errManualRequest
	case hasLimits && !legacy:
		return map[string]any{"error": codeUSDRetired}, nil
	case !hasLimits && !hasPct && !legacy:
		return map[string]any{"error": codePctRequired}, nil
	}
	limits, ok := shareLimits(payload["limits"])
	if !ok {
		return map[string]any{"error": "share_" + nodeconfig.ErrLimit.Code}, nil
	}
	var pct map[string]nodeconfig.PctWindow
	if hasPct {
		fams := nodeconfig.PlanFamilies(nodeconfig.Plan{AICategory: cat})
		if pct, ok = sharePct(payload["limits_pct"], fams); !ok {
			return map[string]any{"error": "share_" + nodeconfig.ErrLimit.Code}, nil
		}
		if id := s.resolve(node); id != "" {
			m.noH5(id, pct)
		}
	}
	now := s.Now()
	start := now
	if v, ok := payload["start"]; ok {
		n, ok := numArg(v)
		if !ok {
			return nil, errManualRequest
		}
		start = n
	}
	var end int64
	mv, hasMonths := payload["months"]
	ev, hasEnd := payload["end"]
	switch {
	case hasMonths && !hasEnd:
		n, ok := numArg(mv)
		if !ok || n < 1 || n > 12 {
			return map[string]any{"error": ErrManualDates.Code}, nil
		}
		end = ManualMonthsEnd(start, int(n))
	case hasEnd && !hasMonths:
		n, ok := numArg(ev)
		if !ok {
			return nil, errManualRequest
		}
		end = n
	default:
		return nil, errManualRequest
	}
	note, ok = operatorNote(note, name, reason)
	if !ok {
		return map[string]any{"error": ErrManualNote.Code}, nil
	}
	iid, owner := s.manualNodeOwner(node)
	if owner == "" {
		return map[string]any{"error": ErrManualNode.Code}, nil
	}
	// The share: an assign-only plan (price 0, not on sale, one seat), as
	// the site's 新建份额 saves it; an assign-only plan of that name is
	// reused as it is, any other plan of that name is a refusal.
	st, err := m.NodeConfig.Load(owner, iid)
	if err != nil || st == nil {
		var ne *nodeconfig.Error
		if errors.As(err, &ne) {
			return map[string]any{"error": "share_" + ne.Code}, nil
		}
		return nil, errManualRequest
	}
	reused := false
	for _, p := range st.Plans {
		if strings.EqualFold(strings.TrimSpace(p.Name), plan) {
			if !p.AssignOnly() {
				return map[string]any{"error": "share_" + nodeconfig.ErrNameTaken.Code}, nil
			}
			reused, plan = true, p.Name
			if pct != nil && !samePct(m.NodeConfig.PlanPct(iid)[p.Ref], pct) {
				// A reused share keeps its own percent: a different one
				// needs another name (or set_pct on its seat).
				return map[string]any{"error": "share_" + nodeconfig.ErrNameTaken.Code}, nil
			}
		}
	}
	var unknown []string
	if pct != nil {
		// The new seat must fit: the seats in use hold at most 100%.
		if err := m.NodeConfig.CheckPctRoom(iid, nil, pct); err != nil {
			if out, ok := pctRefusal(err); ok {
				return out, nil
			}
			var ne *nodeconfig.Error
			if errors.As(err, &ne) {
				return map[string]any{"error": "share_" + ne.Code}, nil
			}
			return nil, err
		}
	}
	if !reused {
		var err error
		p := nodeconfig.Plan{Name: plan, AICategory: cat, Seats: 1, PriceMinor: 0, Currency: "USD", Period: "month", Limits: limits}
		if pct != nil {
			// The owner's percent path (admin console plan save): the
			// percent is stored, dollars follow from the capacity.
			_, unknown, err = m.NodeConfig.AdminSavePlan(iid, p, pct)
		} else {
			err = m.NodeConfig.SavePlan(owner, iid, p)
		}
		var ne *nodeconfig.Error
		switch {
		case errors.As(err, &ne):
			return map[string]any{"error": "share_" + ne.Code}, nil
		case err != nil:
			return nil, err
		}
		if pct != nil {
			// As the sharer's inline share: it goes away with its last seat.
			_ = m.NodeConfig.MarkAutoShare(owner, iid, plan)
		}
	}
	ref, active, err := s.GrantManualPlan(ManualGrant{InstanceID: iid, Email: email, Start: start, End: end, Note: note,
		Actor: OperatorActorPrefix + name, Owner: owner}, plan)
	var se *Error
	switch {
	case errors.As(err, &se):
		return map[string]any{"error": se.Code, "plan_name": plan}, nil
	case err != nil:
		return nil, err
	}
	status := "pending"
	if active {
		status = "active"
	}
	out := map[string]any{"seat": ref, "status": status, "instance_id": iid, "plan_name": plan, "plan_reused": reused,
		"start": strconv.FormatInt(start, 10), "end": strconv.FormatInt(end, 10)}
	if pct != nil {
		out["limits_pct"] = pctWire(pct)
	}
	if len(unknown) > 0 {
		out["unknown"] = unknown
	}
	return out, nil
}
