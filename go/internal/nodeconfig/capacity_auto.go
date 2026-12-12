package nodeconfig

// capacity_auto.go — automatic node capacity from real use (node 1.0.45,
// go-centre-114, docs/node-capacity-from-reality.md). The tier table
// (familylimits.DefaultCapacity) is only an estimate; a node that sends
// cap upstream_spend reports per upstream account what its gateway billed
// in the current 5-hour and weekly window (micro-USD at official API
// prices) next to the account's own used percent. The centre estimates
// the account's real window capacity as spend / used% * 100:
//
//   - only when used% >= AutoMinUsedPct (rounding noise below) and the
//     node sent a spend (the node leaves it out while the window is
//     younger than 30 min (5h) / 12 h (week));
//   - smoothed per account and window: ema = 0.7*ema + 0.3*estimate,
//     updated only when the used percent changed (no new information
//     otherwise); a tier change or a sign-out resets it;
//   - per account never below its tier table value, capped at
//     AutoMaxFactor times it;
//   - the value per AI family is the sum over its accounts (an account
//     without an estimate counts its tier value);
//   - a drop of more than AutoDropPct % from the value in force waits for
//     AutoDropHold reports in a row before it applies;
//   - a pin (manualseats.capacity_pin) wins over it.
//
// The value in force is kept in node_capacity_auto and used everywhere
// the tier capacity was (FamilyCapacity, room checks, the node document:
// a measured AI gets dollars worked out from it, like a pinned one, so
// nodes need no change for the limits themselves).

import (
	"math"
	"strings"

	"openwises/platform/internal/familylimits"
)

// CapacityAutoSchema: per account estimate and the value in force per AI.
var CapacityAutoSchema = []string{
	`CREATE TABLE IF NOT EXISTS node_capacity_est(instance_id TEXT NOT NULL,ref TEXT NOT NULL,win TEXT NOT NULL,family TEXT NOT NULL,tier TEXT NOT NULL,ema INTEGER NOT NULL,last_used INTEGER NOT NULL,updated INTEGER NOT NULL,PRIMARY KEY(instance_id,ref,win))`,
	`CREATE TABLE IF NOT EXISTS node_capacity_auto(instance_id TEXT NOT NULL,family TEXT NOT NULL,h5 INTEGER NOT NULL DEFAULT 0,week INTEGER NOT NULL DEFAULT 0,low_h5 INTEGER NOT NULL DEFAULT 0,low_week INTEGER NOT NULL DEFAULT 0,updated INTEGER NOT NULL,PRIMARY KEY(instance_id,family))`,
}

func init() { Schema = append(Schema, CapacityAutoSchema...) }

const (
	// AutoMinUsedPct: below this used percent no estimate is taken.
	AutoMinUsedPct = 10
	// AutoMaxFactor caps an account at this many times its tier value.
	AutoMaxFactor = 10
	// AutoDropHold: reports in a row before a drop of more than
	// AutoDropPct percent applies.
	AutoDropHold = 3
	AutoDropPct  = 20
)

// tierCapOf is the tier table value of a counted account (ok=false: not
// counted, the same rule as CapacityOf).
func tierCapOf(a UpstreamAccount) (Window, bool) {
	if a.SignedOut() || a.Status == "disabled" || a.Tier == "" {
		return Window{}, false
	}
	c, ok := familylimits.DefaultCapacity[a.Family+"-"+strings.ReplaceAll(a.Tier, "_", "-")]
	if !ok {
		return Window{}, false
	}
	return Window{H5: c.H5, Week: c.Week}, true
}

// AutoEstimate is spend / used% * 100 (0 = no estimate).
func AutoEstimate(spend, used int64) int64 {
	if spend <= 0 || used < AutoMinUsedPct || used > 100 {
		return 0
	}
	return int64(math.Round(float64(spend) * 100 / float64(used)))
}

// AutoSmooth is one EMA step (prev 0: start at est).
func AutoSmooth(prev, est int64) int64 {
	if prev <= 0 {
		return est
	}
	return int64(math.Round(0.7*float64(prev) + 0.3*float64(est)))
}

// AutoClamp keeps v within [table, AutoMaxFactor*table] (v 0: table).
func AutoClamp(v, table int64) int64 {
	if v < table {
		return table
	}
	if table > 0 && v > AutoMaxFactor*table {
		return AutoMaxFactor * table
	}
	return v
}

// AutoStep decides the value in force for one window: target is the new
// sum, cur the value in force (0 = none), low the drop counter. It
// returns the new value in force and counter.
func AutoStep(cur, target, low int64) (int64, int64) {
	if cur <= 0 || target*100 >= cur*(100-AutoDropPct) {
		return target, 0
	}
	low++
	if low >= AutoDropHold {
		return target, 0
	}
	return cur, low
}

type estRow struct {
	tier          string
	ema, lastUsed int64
}

// updateCapacityAuto runs after the upstream rows were replaced, only for
// a report with spend (cap upstream_spend). An account that is signed
// out, disabled, of unknown tier or no longer listed loses its estimate.
func updateCapacityAuto(c ChannelConn, instanceID string, accts []UpstreamAccount, spend bool, now int64) error {
	if !spend {
		return nil
	}
	rows, err := c.Query(`SELECT ref,win,tier,ema,last_used FROM node_capacity_est WHERE instance_id=?`, instanceID)
	if err != nil {
		if missingTable(err) {
			return nil
		}
		return err
	}
	old := map[string]estRow{}
	for _, r := range rows {
		old[rowStr(r, "ref")+"|"+rowStr(r, "win")] = estRow{tier: rowStr(r, "tier"), ema: rowInt(r, "ema"), lastUsed: rowInt(r, "last_used")}
	}
	if _, err := c.Exec(`DELETE FROM node_capacity_est WHERE instance_id=?`, instanceID); err != nil {
		return err
	}
	target := map[string]Window{}
	measured := map[string]bool{}
	for _, a := range accts {
		table, ok := tierCapOf(a)
		if !ok {
			continue
		}
		w := target[a.Family]
		for _, win := range []struct {
			name               string
			used, spent, table int64
			dst                *int64
		}{{"h5", a.H5Used, a.SpendH5, table.H5, &w.H5}, {"week", a.WeekUsed, a.SpendWeek, table.Week, &w.Week}} {
			prev, had := old[a.Ref+"|"+win.name]
			if had && prev.tier != a.Tier {
				had = false // tier change: start again
			}
			ema, last := int64(0), int64(-1)
			if had {
				ema, last = prev.ema, prev.lastUsed
			}
			if est := AutoEstimate(win.spent, win.used); est > 0 && (!had || win.used != last) {
				ema, last = AutoSmooth(ema, est), win.used
			}
			if ema > 0 {
				measured[a.Family] = true
				if _, err := c.Exec(`INSERT INTO node_capacity_est(instance_id,ref,win,family,tier,ema,last_used,updated) VALUES(?,?,?,?,?,?,?,?)`,
					instanceID, a.Ref, win.name, a.Family, a.Tier, ema, last, now); err != nil {
					return err
				}
			}
			*win.dst += AutoClamp(ema, win.table)
		}
		target[a.Family] = w
	}
	cur := map[string][4]int64{}
	if rows, err := c.Query(`SELECT family,h5,week,low_h5,low_week FROM node_capacity_auto WHERE instance_id=?`, instanceID); err == nil {
		for _, r := range rows {
			cur[rowStr(r, "family")] = [4]int64{rowInt(r, "h5"), rowInt(r, "week"), rowInt(r, "low_h5"), rowInt(r, "low_week")}
		}
	}
	if _, err := c.Exec(`DELETE FROM node_capacity_auto WHERE instance_id=?`, instanceID); err != nil {
		return err
	}
	for _, f := range Families {
		if !measured[f] {
			continue // no estimate: the tier table applies
		}
		t, o := target[f], cur[f]
		h5, lowH5 := AutoStep(o[0], t.H5, o[2])
		wk, lowWk := AutoStep(o[1], t.Week, o[3])
		if _, err := c.Exec(`INSERT INTO node_capacity_auto(instance_id,family,h5,week,low_h5,low_week,updated) VALUES(?,?,?,?,?,?,?)`,
			instanceID, f, h5, wk, lowH5, lowWk, now); err != nil {
			return err
		}
	}
	return nil
}

// overrides lays the pins over the automatic values: per AI a pin wins,
// otherwise the measured value (withPins keeps both at or above the
// tier table).
func overrides(auto, pins map[string]Window) map[string]Window {
	out := map[string]Window{}
	for f, w := range auto {
		out[f] = w
	}
	for f, w := range pins {
		out[f] = w
	}
	return out
}

func autoQ(q rowsQuerier, instanceID string) map[string]Window {
	out := map[string]Window{}
	rows, err := q.Query(`SELECT family,h5,week FROM node_capacity_auto WHERE instance_id=?`, instanceID)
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

func autoC(c ChannelConn, instanceID string) map[string]Window {
	out := map[string]Window{}
	rows, err := c.Query(`SELECT family,h5,week FROM node_capacity_auto WHERE instance_id=?`, instanceID)
	if err != nil {
		return out
	}
	for _, r := range rows {
		out[rowStr(r, "family")] = Window{H5: rowInt(r, "h5"), Week: rowInt(r, "week")}
	}
	return out
}

// CapacitySource says where an AI's capacity in force comes from: "pin"
// (set to the real allowance), "measured" (automatic, from real use) or
// "table" (the tier estimate). Factor is the weekly value in force over
// the tier table, one decimal (1 = the table).
type CapacitySource struct {
	Source string
	Factor float64
}

// CapacitySources is CapacitySource per AI with a known capacity.
func (s *Service) CapacitySources(instanceID string) map[string]CapacitySource {
	table := s.TierCapacity(instanceID)
	pins := pinsQ(s.DB, instanceID)
	auto := autoQ(s.DB, instanceID)
	out := map[string]CapacitySource{}
	for f, w := range s.FamilyCapacity(instanceID) {
		src := "table"
		if _, ok := pins[f]; ok {
			src = "pin"
		} else if _, ok := auto[f]; ok {
			src = "measured"
		}
		factor := 1.0
		if t := table[f].Week; t > 0 && w.Week > 0 {
			factor = math.Round(float64(w.Week)/float64(t)*10) / 10
		}
		out[f] = CapacitySource{Source: src, Factor: factor}
	}
	return out
}
