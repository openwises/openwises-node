package nodeconfig

import (
	"context"
	"strings"
)

// admin_plan.go (c92a nodeadmin.plan): a platform administrator manages
// the plans of any node directly, under the node's bound owner and the
// same rules as the owner page (centre 90). Allowances are a percent of
// the node capacity per agent (keyed by family id, never a fixed list);
// the dollar limits follow from the capacity whenever it is known.

// AdminPlans lists the plans of instanceID.
func (s *Service) AdminPlans(instanceID string) ([]Plan, error) {
	owner := s.BoundOwner(instanceID)
	if owner == "" {
		return nil, ErrNotOwner
	}
	st, err := s.Load(owner, instanceID)
	if err != nil {
		return nil, err
	}
	return st.Plans, nil
}

// AdminSavePlan creates (p.Ref "") or edits a plan and, when pct is not
// nil, stores its percents. It returns the plan ref and the agents whose
// capacity is unknown (their percent stays automatic until reported).
func (s *Service) AdminSavePlan(instanceID string, p Plan, pct map[string]PctWindow) (string, []string, error) {
	owner := s.BoundOwner(instanceID)
	if owner == "" {
		return "", nil, ErrNotOwner
	}
	var unknown []string
	if pct != nil {
		p.Limits, unknown = LimitsFromPct(pct, s.FamilyCapacity(instanceID))
	} else if p.Ref != "" {
		// Edit without new percents: keep the current dollar limits.
		if st, err := s.Load(owner, instanceID); err == nil {
			for _, x := range st.Plans {
				if x.Ref == p.Ref {
					p.Limits = x.Limits
				}
			}
		}
	}
	if err := s.SavePlan(owner, instanceID, p); err != nil {
		return "", nil, err
	}
	st, err := s.Load(owner, instanceID)
	if err != nil {
		return "", nil, err
	}
	ref := p.Ref
	if ref == "" {
		for _, x := range st.Plans {
			if strings.EqualFold(x.Name, strings.TrimSpace(p.Name)) {
				ref = x.Ref
			}
		}
	}
	if ref == "" {
		return "", nil, ErrNoPlan
	}
	if pct != nil {
		if err := s.SavePlanPct(owner, instanceID, ref, pct); err != nil {
			return "", nil, err
		}
	}
	return ref, unknown, nil
}

// AdminDeletePlanByOffer is AdminArchivePlan for the managed plan the node
// publishes as offerID (ow-adminop manualseats.plan_delete, go-centre-104):
// the same delete path as the owner's, refused with ErrPlanInUse while any
// seat or subscription uses it; the ref deleted comes back.
func (s *Service) AdminDeletePlanByOffer(instanceID string, offerID int64) (string, PlanUse, error) {
	owner := s.BoundOwner(instanceID)
	if owner == "" {
		return "", PlanUse{}, ErrNotOwner
	}
	if offerID <= 0 {
		return "", PlanUse{}, ErrNoPlan
	}
	st, err := s.Load(owner, instanceID)
	if err != nil {
		return "", PlanUse{}, err
	}
	for _, p := range st.Plans {
		if nodePlanID(context.Background(), s.DB, instanceID, p) == offerID {
			use, err := s.AdminArchivePlan(instanceID, p.Ref)
			return p.Ref, use, err
		}
	}
	return "", PlanUse{}, ErrNoPlan
}

// AdminArchivePlan removes a plan nobody uses. A plan in use is refused
// with ErrPlanInUse and its use (the page offers 「先结束这些席位再归档」).
func (s *Service) AdminArchivePlan(instanceID, ref string) (PlanUse, error) {
	owner := s.BoundOwner(instanceID)
	if owner == "" {
		return PlanUse{}, ErrNotOwner
	}
	err := s.DeletePlan(owner, instanceID, ref)
	if err == ErrPlanInUse {
		if st, e := s.Load(owner, instanceID); e == nil {
			for _, x := range st.Plans {
				if x.Ref == ref {
					uses, _ := s.PlanUses(owner, instanceID, []Plan{x})
					return uses[ref], err
				}
			}
		}
	}
	return PlanUse{}, err
}
