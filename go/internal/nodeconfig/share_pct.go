package nodeconfig

// share_pct.go — allowances as a percent of the node capacity (Kris
// 2026-12-06: never ask the owner for dollars). The node keeps taking
// dollar limits (micro-USD per seat and window); the centre converts a
// percent with the node capacity per AI family: the sum over its reported
// upstream accounts (node_upstream_state, signed in, tier known) of
// familylimits.DefaultCapacity. A family without a known tier has an
// unknown capacity: its percent cannot be converted and stays automatic.

import (
	"context"
	"database/sql"
	"math"
	"strconv"
	"strings"

	"openwises/platform/internal/familylimits"
)

// FamilyCapacity is the node capacity of each family whose accounts
// report a tier (USD micros per window); families missing are unknown.
func (s *Service) FamilyCapacity(instanceID string) map[string]Window {
	return withPins(CapacityOf(s.UpstreamStateOf(instanceID)), overrides(autoQ(s.DB, instanceID), pinsQ(s.DB, instanceID)))
}

// CapacityOf sums the counted accounts.
func CapacityOf(accts []UpstreamAccount) map[string]Window {
	out := map[string]Window{}
	for _, a := range accts {
		if a.SignedOut() || a.Status == "disabled" || a.Tier == "" {
			continue
		}
		c, ok := familylimits.DefaultCapacity[a.Family+"-"+strings.ReplaceAll(a.Tier, "_", "-")]
		if !ok {
			continue
		}
		w := out[a.Family]
		w.H5 += c.H5
		w.Week += c.Week
		out[a.Family] = w
	}
	return out
}

// PctWindow is one family's percent (0 = automatic).
type PctWindow struct{ H5, Week float64 }

// ParsePct reads "30" / "12.5" (0 < pct <= 100); "" is not given.
func ParsePct(s string) (float64, bool, error) {
	s = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(s), "%"))
	if s == "" {
		return 0, false, nil
	}
	v, err := strconv.ParseFloat(s, 64)
	if err != nil || math.IsNaN(v) || v <= 0 || v > 100 {
		return 0, true, ErrLimit
	}
	return math.Round(v*10) / 10, true, nil
}

// LimitsFromPct converts percents to dollar limits with capacity; a
// family with unknown capacity is left automatic and listed in unknown.
func LimitsFromPct(pct map[string]PctWindow, capacity map[string]Window) (Limits, []string) {
	l := Limits{}
	var unknown []string
	for _, f := range Families {
		p, ok := pct[f]
		if !ok || (p.H5 <= 0 && p.Week <= 0) {
			continue
		}
		c, known := capacity[f]
		if !known {
			unknown = append(unknown, f)
			continue
		}
		var w Window
		if p.H5 > 0 && c.H5 > 0 {
			w.H5 = max(int64(math.Round(float64(c.H5)*p.H5/100)), 1)
		}
		if p.Week > 0 && c.Week > 0 {
			w.Week = max(int64(math.Round(float64(c.Week)*p.Week/100)), 1)
		}
		if w.H5 > 0 || w.Week > 0 {
			l[f] = w
		}
	}
	return l, unknown
}

// PctOf is a limit as a percent of the capacity (rounded to 0.1; 0 =
// automatic or unknown capacity).
func PctOf(limit, capacity int64) float64 {
	if limit <= 0 || capacity <= 0 {
		return 0
	}
	return math.Round(float64(limit)*1000/float64(capacity)) / 10
}

// FormatPct is "30" / "12.5".
func FormatPct(v float64) string { return strconv.FormatFloat(v, 'f', -1, 64) }

// AutoShareSchema marks the assign-only plans the centre made by itself
// (an inline 「新建份额」 or a 合并): only these go away with their last
// seat. A plan the owner made on the page stays until the owner deletes it.
const AutoShareSchema = `CREATE TABLE IF NOT EXISTS node_plan_auto(instance_id TEXT NOT NULL,name TEXT NOT NULL,created INTEGER NOT NULL,PRIMARY KEY(instance_id,name))`

func init() { Schema = append(Schema, AutoShareSchema) }

// MarkAutoShare records that the plan named name was made for one
// assignment.
func (s *Service) MarkAutoShare(owner, instanceID, name string) error {
	if err := s.mustOwn(owner, instanceID); err != nil {
		return err
	}
	_, err := s.DB.Exec(`INSERT INTO node_plan_auto(instance_id,name,created) VALUES(?,?,?) ON CONFLICT(instance_id,name) DO NOTHING`, instanceID, strings.ToLower(strings.TrimSpace(name)), s.now())
	return err
}

func (s *Service) autoShare(q Querier, instanceID, name string) bool {
	var n int
	err := q.QueryRowContext(context.Background(), `SELECT count(*) FROM node_plan_auto WHERE instance_id=? AND name=?`, instanceID, strings.ToLower(strings.TrimSpace(name))).Scan(&n)
	return err == nil && n > 0
}

// PlanPctSchema keeps the owner's percent per plan and agent (tenths of a
// percent; 0 = automatic). It is the owner's setting: the dollar limits
// sent to the node are worked out from it whenever the plans are loaded,
// so a node whose capacity is unknown today gets them as soon as it
// reports its account tiers (and a capacity change rescales them).
const PlanPctSchema = `CREATE TABLE IF NOT EXISTS node_plan_pct(instance_id TEXT NOT NULL,ref TEXT NOT NULL,family TEXT NOT NULL,h5 INTEGER NOT NULL DEFAULT 0,week INTEGER NOT NULL DEFAULT 0,updated INTEGER NOT NULL,PRIMARY KEY(instance_id,ref,family))`

func init() { Schema = append(Schema, PlanPctSchema) }

// SavePlanPct replaces the percents of the owner's plan ref.
func (s *Service) SavePlanPct(owner, instanceID, ref string, pct map[string]PctWindow) error {
	if err := s.mustOwn(owner, instanceID); err != nil {
		return err
	}
	now := s.now()
	return s.tx(func(tx *sql.Tx) error {
		if _, err := tx.Exec(`DELETE FROM node_plan_pct WHERE instance_id=? AND ref=?`, instanceID, ref); err != nil {
			return err
		}
		for _, f := range Families {
			w, ok := pct[f]
			if !ok || (w.H5 <= 0 && w.Week <= 0) {
				continue
			}
			if _, err := tx.Exec(`INSERT INTO node_plan_pct(instance_id,ref,family,h5,week,updated) VALUES(?,?,?,?,?,?)`, instanceID, ref, f,
				int64(math.Round(w.H5*10)), int64(math.Round(w.Week*10)), now); err != nil {
				return err
			}
		}
		return bump(tx, instanceID, now)
	})
}

// PlanPct is the stored percents of every plan of the node (by ref).
func (s *Service) PlanPct(instanceID string) map[string]map[string]PctWindow {
	return planPct(s.DB, instanceID)
}

type rowsQuerier interface {
	Query(query string, args ...any) (*sql.Rows, error)
}

func planPct(q rowsQuerier, instanceID string) map[string]map[string]PctWindow {
	out := map[string]map[string]PctWindow{}
	rows, err := q.Query(`SELECT ref,family,h5,week FROM node_plan_pct WHERE instance_id=?`, instanceID)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var ref, f string
		var h5, wk int64
		if rows.Scan(&ref, &f, &h5, &wk) != nil {
			continue
		}
		if out[ref] == nil {
			out[ref] = map[string]PctWindow{}
		}
		out[ref][f] = PctWindow{H5: float64(h5) / 10, Week: float64(wk) / 10}
	}
	return out
}

// capacityQ is FamilyCapacity on any query surface.
func capacityQ(q rowsQuerier, instanceID string) map[string]Window {
	rows, err := q.Query(`SELECT family,tier,status FROM node_upstream_state WHERE instance_id=?`, instanceID)
	if err != nil {
		return map[string]Window{}
	}
	defer rows.Close()
	var accts []UpstreamAccount
	for rows.Next() {
		var a UpstreamAccount
		if rows.Scan(&a.Family, &a.Tier, &a.Status) == nil {
			accts = append(accts, a)
		}
	}
	return withPins(CapacityOf(accts), overrides(autoQ(q, instanceID), pinsQ(q, instanceID)))
}

// applyPct works the stored percents into the plans' dollar limits for
// every agent whose capacity is known (others keep their stored limits).
func applyPct(q rowsQuerier, instanceID string, plans []Plan) {
	pct := planPct(q, instanceID)
	if len(pct) == 0 {
		return
	}
	capacity := capacityQ(q, instanceID)
	for i := range plans {
		p, ok := pct[plans[i].Ref]
		if !ok {
			continue
		}
		lim, _ := LimitsFromPct(p, capacity)
		if plans[i].Limits == nil {
			plans[i].Limits = Limits{}
		}
		for f, w := range lim {
			plans[i].Limits[f] = w
		}
	}
}
