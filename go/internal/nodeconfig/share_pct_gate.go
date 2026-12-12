package nodeconfig

// share_pct_gate.go — go-centre-108 (Kris 12-11): test and gate seats
// (our own CI tooling, e.g. Hanoi's 「CI 测试」) never take allowance from
// real users. An operator marks such a plan (manualseats.plan_gate); its
// seats are left out of the 100% sum of CheckPctRoom. Nothing else about
// the plan changes (the node keeps enforcing its own limits).

import (
	"context"
	"strings"
)

// PlanGateSchema lists the gate/test plans by node and plan ref.
const PlanGateSchema = `CREATE TABLE IF NOT EXISTS node_plan_gate(instance_id TEXT NOT NULL,ref TEXT NOT NULL,actor TEXT NOT NULL,at INTEGER NOT NULL,PRIMARY KEY(instance_id,ref))`

func init() { Schema = append(Schema, PlanGateSchema) }

// gatePlans is the set of gate plan refs of instanceID.
func gatePlans(q rowsQuerier, instanceID string) map[string]bool {
	out := map[string]bool{}
	rows, err := q.Query(`SELECT ref FROM node_plan_gate WHERE instance_id=?`, instanceID)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var ref string
		if rows.Scan(&ref) == nil {
			out[ref] = true
		}
	}
	return out
}

// SetPlanGate marks (on) or unmarks a plan as a gate/test plan, by its
// plan ref (np_…, as pct_over held_by shows it) or, when ref is "", by the
// offer id it is published as; it returns the plan's ref and name.
func (s *Service) SetPlanGate(instanceID, ref string, offerID int64, on bool, actor string) (string, string, error) {
	owner := s.BoundOwner(instanceID)
	if owner == "" {
		return "", "", ErrNotOwner
	}
	if ref == "" && offerID <= 0 {
		return "", "", ErrNoPlan
	}
	st, err := s.Load(owner, instanceID)
	if err != nil {
		return "", "", err
	}
	for _, p := range st.Plans {
		if ref != "" && p.Ref != ref || ref == "" && nodePlanID(context.Background(), s.DB, instanceID, p) != offerID {
			continue
		}
		if on {
			_, err = s.DB.Exec(`INSERT INTO node_plan_gate(instance_id,ref,actor,at) VALUES(?,?,?,?) ON CONFLICT(instance_id,ref) DO NOTHING`, instanceID, p.Ref, strings.TrimSpace(actor), s.now())
		} else {
			_, err = s.DB.Exec(`DELETE FROM node_plan_gate WHERE instance_id=? AND ref=?`, instanceID, p.Ref)
		}
		return p.Ref, p.Name, err
	}
	return "", "", ErrNoPlan
}
