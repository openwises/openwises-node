package nodeconfig

// capacity_pin.go — go-centre-111 (Kris 12-11): percent must mean percent
// of the real upstream allowance. The tier table (familylimits) is only a
// default estimate; on Hanoi it gave USD 300/week for an account whose
// real week is about USD 1,300. A pinned capacity per node and AI
// (operator op manualseats.capacity_pin, audited) replaces the tier
// estimate everywhere the centre works with percent (room check, plan
// save) and in the node document: for a pinned AI the centre sends the
// dollars worked out from the pin and leaves limits_pct out, so every node
// version applies it without a node change. Never below the tier table.
// manualseats.capacity also shows a measured estimate (seat spend this
// week / account week used %) to help choose the pin; it is not applied
// by itself.

import (
	"database/sql"
	"math"
)

// CapacityPinSchema keeps the pinned capacity (micro-USD per window).
const CapacityPinSchema = `CREATE TABLE IF NOT EXISTS node_capacity_pin(instance_id TEXT NOT NULL,family TEXT NOT NULL,h5 INTEGER NOT NULL DEFAULT 0,week INTEGER NOT NULL DEFAULT 0,actor TEXT NOT NULL,at INTEGER NOT NULL,PRIMARY KEY(instance_id,family))`

func init() { Schema = append(Schema, CapacityPinSchema) }

// withPins lays the pins over the tier capacity: a pinned window wins
// when it is above the tier value (never below the table).
func withPins(capacity map[string]Window, pins map[string]Window) map[string]Window {
	out := map[string]Window{}
	for f, w := range capacity {
		out[f] = w
	}
	for f, p := range pins {
		w := out[f]
		if p.H5 > w.H5 {
			w.H5 = p.H5
		}
		if p.Week > w.Week {
			w.Week = p.Week
		}
		if w.H5 > 0 || w.Week > 0 {
			out[f] = w
		}
	}
	return out
}

func pinsQ(q rowsQuerier, instanceID string) map[string]Window {
	out := map[string]Window{}
	rows, err := q.Query(`SELECT family,h5,week FROM node_capacity_pin WHERE instance_id=?`, instanceID)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var f string
		var w Window
		if rows.Scan(&f, &w.H5, &w.Week) == nil {
			out[f] = w
		}
	}
	return out
}

func pinsC(c ChannelConn, instanceID string) map[string]Window {
	out := map[string]Window{}
	rows, err := c.Query(`SELECT family,h5,week FROM node_capacity_pin WHERE instance_id=?`, instanceID)
	if err != nil {
		return out
	}
	for _, r := range rows {
		out[rowStr(r, "family")] = Window{H5: rowInt(r, "h5"), Week: rowInt(r, "week")}
	}
	return out
}

// capacityC is the capacity with pins on the channel connection.
func capacityC(c ChannelConn, instanceID string) map[string]Window {
	var accts []UpstreamAccount
	if rows, err := c.Query(`SELECT family,tier,status FROM node_upstream_state WHERE instance_id=?`, instanceID); err == nil {
		for _, r := range rows {
			accts = append(accts, UpstreamAccount{Family: rowStr(r, "family"), Tier: rowStr(r, "tier"), Status: rowStr(r, "status")})
		}
	}
	return withPins(CapacityOf(accts), overrides(autoC(c, instanceID), pinsC(c, instanceID)))
}

// CapacityPins is the pinned capacity of the node.
func (s *Service) CapacityPins(instanceID string) map[string]Window { return pinsQ(s.DB, instanceID) }

// TierCapacity is the tier-table capacity without pins.
func (s *Service) TierCapacity(instanceID string) map[string]Window {
	return CapacityOf(s.UpstreamStateOf(instanceID))
}

// SetCapacityPin pins (w non-zero) or clears (w zero) family's capacity.
func (s *Service) SetCapacityPin(instanceID, family string, w Window, actor string) error {
	ok := false
	for _, f := range Families {
		ok = ok || f == family
	}
	if !ok || w.H5 < 0 || w.Week < 0 {
		return ErrLimit
	}
	if s.BoundOwner(instanceID) == "" {
		return ErrNotOwner
	}
	now := s.now()
	return s.tx(func(tx *sql.Tx) error {
		if _, err := tx.Exec(`DELETE FROM node_capacity_pin WHERE instance_id=? AND family=?`, instanceID, family); err != nil {
			return err
		}
		if w.H5 > 0 || w.Week > 0 {
			if _, err := tx.Exec(`INSERT INTO node_capacity_pin(instance_id,family,h5,week,actor,at) VALUES(?,?,?,?,?,?)`, instanceID, family, w.H5, w.Week, actor, now); err != nil {
				return err
			}
		}
		return bump(tx, instanceID, now)
	})
}

// MeasuredWeek estimates family's real weekly capacity from what the
// centre sees: the seats' spend this week (reported usage % of each
// seat's weekly dollar limit) over the accounts' mean weekly used %.
// Seats without a dollar limit and the owner's own use are not seen, so
// it is a lower bound; 0 when nothing usable (accounts below 5% used).
func (s *Service) MeasuredWeek(instanceID, family string) int64 {
	var used, n float64
	for _, a := range s.UpstreamStateOf(instanceID) {
		if a.Family == family && !a.SignedOut() && a.Status != "disabled" && a.WeekUsed >= 0 {
			used += float64(a.WeekUsed)
			n++
		}
	}
	if n == 0 || used/n < 5 {
		return 0
	}
	rows, err := s.DB.Query(`SELECT seat_ref FROM node_seat_usage WHERE instance_id=?`, instanceID)
	if err != nil {
		return 0
	}
	var refs []string
	for rows.Next() {
		var r string
		if rows.Scan(&r) == nil {
			refs = append(refs, r)
		}
	}
	rows.Close()
	usage := s.SeatUsageOf(refs)
	limit := s.seatWeekLimits(instanceID, family, refs)
	var spend float64
	for ref, u := range usage {
		if fu, ok := u[family]; ok && limit[ref] > 0 {
			spend += float64(limit[ref]) * float64(fu.Week) / 100
		}
	}
	if spend <= 0 {
		return 0
	}
	// n accounts each used/n %: capacity = spend / (mean used %) .
	return int64(math.Round(spend * 100 / (used / n)))
}

// seatWeekLimits is each seat's weekly dollar limit for family (by its
// order's plan name).
func (s *Service) seatWeekLimits(instanceID, family string, refs []string) map[string]int64 {
	out := map[string]int64{}
	owner := s.BoundOwner(instanceID)
	if owner == "" {
		return out
	}
	st, err := s.Load(owner, instanceID)
	if err != nil {
		return out
	}
	byName := map[string]int64{}
	for _, p := range st.Plans {
		byName[p.Name] = p.Limits[family].Week
	}
	for _, ref := range refs {
		var name string
		if s.DB.QueryRow(`SELECT plan_name FROM seat_orders WHERE order_ref=?`, ref).Scan(&name) == nil {
			out[ref] = byName[name]
		}
	}
	return out
}

// PinCut is a percent seat that a lower capacity would leave below what it
// has already used in the current week (go-centre-112, review F2).
type PinCut struct {
	Seat, Family    string
	UsedUSD, NewUSD int64
}

// PinCutCheck reports the first percent seat whose week allowance under
// newPin (zero = cleared) would fall to or below its reported use.
func (s *Service) PinCutCheck(instanceID, family string, newPin Window) *PinCut {
	pins := pinsQ(s.DB, instanceID)
	oldCap := withPins(s.TierCapacity(instanceID), pins)[family]
	if newPin.H5 > 0 || newPin.Week > 0 {
		pins[family] = newPin
	} else {
		delete(pins, family)
	}
	newCap := withPins(s.TierCapacity(instanceID), pins)[family]
	if newCap.Week >= oldCap.Week {
		return nil
	}
	owner := s.BoundOwner(instanceID)
	if owner == "" {
		return nil
	}
	st, err := s.Load(owner, instanceID)
	if err != nil {
		return nil
	}
	stored := s.PlanPct(instanceID)
	byName := map[string]float64{}
	for _, p := range st.Plans {
		if w, ok := stored[p.Ref][family]; ok && w.Week > 0 {
			byName[p.Name] = w.Week
		}
	}
	rows, err := s.DB.Query(`SELECT u.seat_ref,COALESCE(o.plan_name,q.plan_name,'') FROM node_seat_usage u LEFT JOIN seat_orders o ON o.order_ref=u.seat_ref LEFT JOIN seat_manual_pending q ON q.seat_ref=u.seat_ref WHERE u.instance_id=?`, instanceID)
	if err != nil {
		return nil
	}
	type sp struct {
		ref string
		pct float64
	}
	var seats []sp
	for rows.Next() {
		var ref, name string
		if rows.Scan(&ref, &name) == nil && byName[name] > 0 {
			seats = append(seats, sp{ref, byName[name]})
		}
	}
	rows.Close()
	for _, x := range seats {
		u, ok := s.SeatUsageOf([]string{x.ref})[x.ref][family]
		if !ok {
			continue
		}
		used := float64(oldCap.Week) * x.pct / 100 * float64(u.Week) / 100
		nw := float64(newCap.Week) * x.pct / 100
		if used >= nw {
			return &PinCut{Seat: x.ref, Family: family, UsedUSD: int64(used), NewUSD: int64(nw)}
		}
	}
	return nil
}

// PinnedNodes lists every pin (instance -> family -> window), for the
// rollback check (go-centre-112, review F1).
func (s *Service) PinnedNodes() map[string]map[string]Window {
	out := map[string]map[string]Window{}
	rows, err := s.DB.Query(`SELECT instance_id,family,h5,week FROM node_capacity_pin`)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var iid, f string
		var w Window
		if rows.Scan(&iid, &f, &w.H5, &w.Week) == nil {
			if out[iid] == nil {
				out[iid] = map[string]Window{}
			}
			out[iid][f] = w
		}
	}
	return out
}
