package seatcheckout

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"unicode/utf8"

	"openwises/platform/internal/adminop"
	"openwises/platform/internal/nodeconfig"
)

// ManualManager serves the configuration-channel operations of the
// platform admin's 「手动分配席位」 page (/admin/manual-seats):
//
//	manualseats.list   {"status","q","test","offset"}               -> {"seats":[...],"counts",...}
//	manualseats.lookup {"email"}                                     -> {"state","name"}
//	manualseats.nodes  {"q"}                                         -> {"nodes":[...],"total"}
//	manualseats.plans  {"instance"}                                  -> {"plans":[...]}
//	manualseats.grant  {"instance","offer","email","start","end","note"} -> {"seat"}
//	manualseats.extend {"seat","end","note"}                         -> {"ok":true}
//	manualseats.revoke {"seat","note"}                               -> {"ok":true}
//	manualseats.move   {"seat","email","instance","offer","note"}    -> {"seat"}
//	  (c92a 移动 / 换套餐: "" keeps the user / node; same end, no proration)
//	manualseats.share_grant (operators only, manual_operator.go)
//	manualseats.plan_delete {"instance_id","offer"} (operators only, go-centre-104)
//	manualseats.set_pct {"seat","limits_pct"} | {"seats":[...]} (operators only, go-centre-107)
//	manualseats.plan_gate {"instance_id","offer","gate":"on|off"} (operators only, go-centre-108)
//
// An ow-adminop operator (actor "operator-<name>: <reason>", reason
// required) may run list/lookup/nodes/plans/grant/extend/revoke and
// share_grant; its writes act under the node owner's rules and are
// audited as "operator:<name>" with the reason in the note (go-centre-89).
//
// start/end are unix seconds (strings on the wire). The actor is the
// admin account; a refusal comes back as {"error":"<code>"} so the page
// shows the bilingual text.
type ManualManager struct {
	S         func() *Service
	DB        *sql.DB
	Authorize func(context.Context, string) error
	// NodeConfig saves share_grant's assign-only plan (nil: share_grant
	// is refused).
	NodeConfig *nodeconfig.Service
}

func (m ManualManager) UsesAccountsDB(db *sql.DB) bool { return m.DB != nil && m.DB == db }

var errManualRequest = errors.New("Invalid manual seat request")

func strArg(p map[string]any, k string) string { v, _ := p[k].(string); return v }

func intArg(p map[string]any, k string) int64 {
	n, err := strconv.ParseInt(strArg(p, k), 10, 64)
	if err != nil {
		return 0
	}
	return n
}

func keysOnly(p map[string]any, keys ...string) bool {
	if len(p) > len(keys) {
		return false
	}
	ok := map[string]bool{}
	for _, k := range keys {
		ok[k] = true
	}
	for k, v := range p {
		if _, s := v.(string); !ok[k] || !s {
			return false
		}
	}
	return true
}

// Perform runs one operation (without the "manualseats." prefix).
func (m ManualManager) Perform(ctx context.Context, operation string, payload map[string]any, actor string) (map[string]any, error) {
	if m.S == nil || m.DB == nil || m.Authorize == nil || m.Authorize(ctx, actor) != nil {
		return nil, errManualRequest
	}
	opName, opReason, operator := adminop.Parse(actor)
	opReason = strings.TrimSpace(opReason)
	if operator && (opReason == "" || !operatorOps[operation]) {
		return nil, errManualRequest
	}
	if !operator && (operation == "share_grant" || operation == "set_pct" || operation == "plan_gate" || operation == "set_usd" || operation == "capacity_pin" || operation == "capacity" || operation == "pins") {
		return nil, errManualRequest
	}
	s := m.S()
	if s == nil {
		return nil, errManualRequest
	}
	clone := *s
	clone.ManualAdminAuthorize = m.Authorize
	if operator {
		clone.manualOperator = actor
	}
	s = clone.WithManualAdminContext(ctx)
	refuse := func(err error) (map[string]any, error) {
		var e *Error
		if errors.As(err, &e) {
			return map[string]any{"error": e.Code}, nil
		}
		return nil, err
	}
	switch operation {
	case "plan_delete":
		if !operator {
			return nil, errManualRequest
		}
		return m.operatorPlanDelete(ctx, s, payload, opName, opReason)
	case "list":
		if !keysOnly(payload, "status", "q", "test", "offset") {
			return nil, errManualRequest
		}
		offset := intArg(payload, "offset")
		if offset < 0 || offset > 1000000 {
			return nil, errManualRequest
		}
		status := strArg(payload, "status")
		switch status {
		case "", ManualStateActive, ManualStateActivating, ManualStateSoon, ManualStateEnded, ManualStateRevoked, ManualStateScheduled:
		default:
			return nil, errManualRequest
		}
		q := strArg(payload, "q")
		if len(q) > 200 {
			return nil, errManualRequest
		}
		page, counts, hasMore, err := s.ManualAdminList(ManualListQuery{Status: status, Q: q, Test: strArg(payload, "test") == "1", Offset: int(offset)})
		if err != nil {
			return nil, err
		}
		out := []any{}
		for _, x := range page {
			out = append(out, map[string]any{"seat": x.SeatRef, "instance": x.InstanceID, "email": x.Email, "name": x.Name, "plan": x.PlanName,
				"seats": strconv.FormatInt(x.Seats, 10), "actor": x.Actor, "actor_email": x.ActorEmail, "note": x.Note, "status": x.Status, "state": x.State,
				"start": strconv.FormatInt(x.Start, 10), "end": strconv.FormatInt(x.End, 10), "delivered": x.Delivered, "test": x.Test,
				"hostname": x.Place.Hostname, "city": x.Place.City, "city_en": x.Place.CityEn, "country": x.Place.Country})
		}
		cnt := map[string]any{}
		for k, v := range counts {
			if k == "" {
				k = "all"
			}
			cnt[k] = strconv.Itoa(v)
		}
		result := map[string]any{"seats": out, "counts": cnt, "offset": strconv.FormatInt(offset, 10), "has_more": hasMore}
		raw, err := json.Marshal(result)
		if err != nil || len(raw) > 200000 {
			return nil, errManualRequest
		}
		return result, nil
	case "lookup":
		if !keysOnly(payload, "email") {
			return nil, errManualRequest
		}
		l := s.LookupManualAccount(strArg(payload, "email"))
		return map[string]any{"state": l.State, "name": l.Name}, nil
	case "nodes":
		if !keysOnly(payload, "q") {
			return nil, errManualRequest
		}
		picks, err := s.ManualPickNodes()
		if err != nil {
			return nil, err
		}
		plain := make([]ManualNode, len(picks))
		for i := range picks {
			plain[i] = picks[i].ManualNode
		}
		keep := map[string]bool{}
		for _, n := range MatchManualNodes(plain, strArg(payload, "q")) {
			keep[n.InstanceID] = true
		}
		out := []any{}
		for _, n := range picks {
			if !keep[n.InstanceID] {
				continue
			}
			out = append(out, map[string]any{"instance": n.InstanceID, "hostname": n.Hostname, "city": n.City, "city_en": n.CityEn, "country": n.Country, "owner_email": n.OwnerEmail,
				"online": n.Online, "used": strconv.FormatInt(n.Used, 10), "cap": strconv.FormatInt(n.Cap, 10), "limited": n.Limited,
				"plans": strconv.Itoa(n.Plans), "test": n.Test, "unusable": n.UnusableReason})
		}
		return map[string]any{"nodes": out, "total": strconv.Itoa(len(picks))}, nil
	case "plans":
		if !keysOnly(payload, "instance") {
			return nil, errManualRequest
		}
		id, plans, err := s.ManualPlans(strArg(payload, "instance"), "")
		if err != nil {
			return refuse(err)
		}
		out := []any{}
		for _, p := range plans {
			out = append(out, map[string]any{"offer": strconv.FormatInt(p.OfferID, 10), "name": p.Name, "name_en": p.NameEn, "seats": strconv.FormatInt(p.Seats, 10), "enabled": p.Enabled,
				"limited": p.Limited, "remaining": strconv.FormatInt(p.Remaining, 10)})
		}
		return map[string]any{"instance": id, "plans": out}, nil
	case "grant":
		if !keysOnly(payload, "instance", "offer", "email", "start", "end", "note", "over_limit") {
			return nil, errManualRequest
		}
		if operator {
			if _, ok := payload["over_limit"]; ok {
				return nil, errManualRequest
			}
			note, ok := operatorNote(strArg(payload, "note"), opName, opReason)
			if !ok {
				return refuse(ErrManualNote)
			}
			iid, owner := s.manualNodeOwner(strArg(payload, "instance"))
			if owner == "" {
				return refuse(ErrManualNode)
			}
			ref, err := s.GrantManual(ManualGrant{InstanceID: iid, OfferID: intArg(payload, "offer"), Email: strArg(payload, "email"),
				Start: intArg(payload, "start"), End: intArg(payload, "end"), Note: note, Actor: OperatorActorPrefix + opName, Owner: owner})
			if err != nil {
				return refuse(err)
			}
			return map[string]any{"seat": ref}, nil
		}
		reason := strArg(payload, "over_limit")
		if utf8.RuneCountInString(reason) > ManualNoteMax {
			return refuse(ErrManualNote)
		}
		ref, err := s.GrantManual(ManualGrant{InstanceID: strArg(payload, "instance"), OfferID: intArg(payload, "offer"), Email: strArg(payload, "email"),
			Start: intArg(payload, "start"), End: intArg(payload, "end"), Note: strArg(payload, "note"), Actor: "admin:" + actor, OverLimit: reason})
		if err != nil {
			return refuse(err)
		}
		return map[string]any{"seat": ref}, nil
	case "extend":
		if !keysOnly(payload, "seat", "end", "note") {
			return nil, errManualRequest
		}
		actorAs, owner, note := "admin:"+actor, "", strArg(payload, "note")
		if operator {
			var ok bool
			if note, ok = operatorNote(note, opName, opReason); !ok {
				return refuse(ErrManualNote)
			}
			if owner = s.manualSeatOwner(strArg(payload, "seat")); owner == "" {
				return refuse(ErrManualUnknown)
			}
			actorAs = OperatorActorPrefix + opName
		}
		if err := s.ExtendManual(strArg(payload, "seat"), intArg(payload, "end"), actorAs, owner, note); err != nil {
			return refuse(err)
		}
		return map[string]any{"ok": true}, nil
	case "move":
		if !keysOnly(payload, "seat", "email", "instance", "offer", "note") || intArg(payload, "offer") <= 0 {
			return nil, errManualRequest
		}
		ref, err := s.MoveManual(ManualMove{Seat: strArg(payload, "seat"), Email: strArg(payload, "email"), InstanceID: strArg(payload, "instance"),
			OfferID: intArg(payload, "offer"), Note: strArg(payload, "note"), Actor: "admin:" + actor})
		if err != nil {
			return refuse(err)
		}
		return map[string]any{"seat": ref}, nil
	case "revoke":
		if !keysOnly(payload, "seat", "note") {
			return nil, errManualRequest
		}
		actorAs, owner, note := "admin:"+actor, "", strArg(payload, "note")
		if operator {
			var ok bool
			if note, ok = operatorNote(note, opName, opReason); !ok {
				return refuse(ErrManualNote)
			}
			if owner = s.manualSeatOwner(strArg(payload, "seat")); owner == "" {
				return refuse(ErrManualUnknown)
			}
			actorAs = OperatorActorPrefix + opName
		}
		if err := s.RevokeManual(strArg(payload, "seat"), actorAs, owner, note); err != nil {
			return refuse(err)
		}
		return map[string]any{"ok": true}, nil
	case "share_grant":
		return m.operatorShareGrant(s, payload, actor, opName, opReason)
	case "set_pct":
		return m.operatorSetPct(ctx, s, payload, opName, opReason)
	case "capacity_pin":
		return m.operatorCapacityPin(ctx, s, payload, opName, opReason)
	case "pins":
		return m.operatorPins(s, payload)
	case "capacity":
		return m.operatorCapacity(s, payload)
	case "set_usd":
		return m.operatorSetUSD(ctx, s, payload, opName, opReason)
	case "plan_gate":
		return m.operatorPlanGate(ctx, s, payload, opName, opReason)
	}
	return nil, errManualRequest
}
