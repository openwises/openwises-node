package nodeconfig

// location_gate.go — -18 (Kris 2026-11-27): a node goes on sale only with
// a location of the canonical city list (nodeplace). SavePlan with a plan
// on sale, SetEnabled(true) and ResumeSales refuse without one, so every
// path that puts a plan on sale is covered: the owner's 我的节点 and plan
// pages, the Desktop publish (-15c2, through SavePlan) and the admin plan
// draft publish (PublishPlanDraft, through SavePlan). Taking plans off
// sale is never refused.

import (
	"context"

	"openwises/platform/internal/nodeplace"
)

// ErrLocationRequired: the node has no city of the list yet.
var ErrLocationRequired = &Error{"location_required", "先设置节点位置（从城市列表中选择），才能开售套餐。", "Set the node's location (a city from the list) before putting plans on sale."}

// locationMissing reports whether instanceID has no city of the list.
func (s *Service) locationMissing(instanceID string) bool {
	return !nodeplace.Located(context.Background(), s.DB, instanceID)
}
