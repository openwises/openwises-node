package nodeconfig

// share_pct_room.go — go-centre-107 (Kris 12-11): seat allowances are a
// percent of the node's upstream capacity per AI; the seats in use on a
// node may hold at most 100% of each AI's capacity per window. The
// operator's manualseats.share_grant / set_pct check the room here before
// they save anything.

import (
	"context"
	"math"
	"strings"
)

// PctOver refuses a percent that would push an AI past 100% of the node
// capacity in one window. Used is what the other seats already hold, Left
// is 100 - Used (never below 0), Asked is the new percent.
type PctOver struct {
	Family, Window    string
	Used, Left, Asked float64
	// Held is what makes up Used (plans with seats, that AI and window).
	Held []PctHeld
}

// PctHeld is one plan's share of the used percent.
type PctHeld struct {
	Name, Ref string
	Seats     int64
	Pct       float64 // per seat
}

func (e *PctOver) Error() string { return "pct_over" }

// PlanFamilies are the agents a plan covers (its AI category and name;
// the first family when none is named), as the owner page reads them.
func PlanFamilies(p Plan) []string {
	c := strings.ToLower(p.AICategory + " " + p.Name)
	var out []string
	for _, f := range Families {
		if strings.Contains(c, f) {
			out = append(out, f)
		}
	}
	if len(out) == 0 && len(Families) > 0 {
		out = append(out, Families[0])
	}
	return out
}

// planPctOf is a plan's percent per agent: the stored percent, else its
// dollar limits as a percent of the capacity (0 = automatic or unknown).
func planPctOf(p Plan, stored map[string]PctWindow, capacity map[string]Window) map[string]PctWindow {
	out := map[string]PctWindow{}
	for _, f := range PlanFamilies(p) {
		if w, ok := stored[f]; ok {
			out[f] = w
			continue
		}
		l, c := p.Limits[f], capacity[f]
		out[f] = PctWindow{H5: PctOf(l.H5, c.H5), Week: PctOf(l.Week, c.Week)}
	}
	return out
}

// PlanPctNow is a plan's percent per agent as CheckPctRoom counts it
// (stored percent, else its dollar limits over the capacity).
func (s *Service) PlanPctNow(instanceID string, p Plan) map[string]PctWindow {
	return planPctOf(p, s.PlanPct(instanceID)[p.Ref], s.FamilyCapacity(instanceID))
}

// PctUsed sums, per agent and window, the percent held by the seats in use
// on the node: each plan's percent times its seats (centre subscriptions
// incl. hand-assigned seats, hand-assigned seats waiting for the node,
// node-local users). Plans whose ref is in skip are left out.
func (s *Service) PctUsed(instanceID string, skip map[string]bool) (map[string]PctWindow, error) {
	used, _, err := s.pctUsed(instanceID, skip)
	return used, err
}

// pctUsed is PctUsed with the plans holding it per agent; gate/test
// plans (share_pct_gate.go) are never counted.
func (s *Service) pctUsed(instanceID string, skip map[string]bool) (map[string]PctWindow, map[string][]heldWin, error) {
	owner := s.BoundOwner(instanceID)
	if owner == "" {
		return nil, nil, ErrNotOwner
	}
	st, err := s.Load(owner, instanceID)
	if err != nil {
		return nil, nil, err
	}
	stored, capacity, gate := s.PlanPct(instanceID), s.FamilyCapacity(instanceID), gatePlans(s.DB, instanceID)
	ctx, now := context.Background(), s.now()
	used, held := map[string]PctWindow{}, map[string][]heldWin{}
	for _, p := range st.Plans {
		if skip[p.Ref] || gate[p.Ref] {
			continue
		}
		u, err := planUse(ctx, s.DB, instanceID, p, now)
		if err != nil {
			return nil, nil, err
		}
		n := u.Platform + u.Local + u.Pending
		if n <= 0 {
			continue
		}
		for f, w := range planPctOf(p, stored[p.Ref], capacity) {
			x := used[f]
			x.H5 += w.H5 * float64(n)
			x.Week += w.Week * float64(n)
			used[f] = x
			held[f] = append(held[f], heldWin{p.Name, p.Ref, n, w})
		}
	}
	return used, held, nil
}

type heldWin struct {
	name, ref string
	seats     int64
	w         PctWindow
}

// CheckPctRoom refuses with *PctOver when the seats in use (plans in skip
// left out) plus add exceed 100% of an agent's capacity in a window.
func (s *Service) CheckPctRoom(instanceID string, skip map[string]bool, add map[string]PctWindow) error {
	used, held, err := s.pctUsed(instanceID, skip)
	if err != nil {
		return err
	}
	r := func(v float64) float64 { return math.Round(v*10) / 10 }
	for _, f := range Families {
		a, ok := add[f]
		if !ok {
			continue
		}
		u := used[f]
		for _, c := range []struct {
			win         string
			used, asked float64
		}{{"5h", u.H5, a.H5}, {"week", u.Week, a.Week}} {
			if c.asked > 0 && r(c.used+c.asked) > 100 {
				e := &PctOver{Family: f, Window: c.win, Used: r(c.used), Left: r(max(100-c.used, 0)), Asked: r(c.asked)}
				for _, h := range held[f] {
					v := h.w.H5
					if c.win == "week" {
						v = h.w.Week
					}
					if v > 0 {
						e.Held = append(e.Held, PctHeld{Name: h.name, Ref: h.ref, Seats: h.seats, Pct: r(v)})
					}
				}
				return e
			}
		}
	}
	return nil
}
