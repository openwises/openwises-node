//go:build linux

package runtimes

import (
	"openwises/platform/internal/codexdefaults"
	"openwises/platform/internal/gatewayplan"
)

// codexPlanDefaults applies the same defaults to the file adapter and the real
// version-bound native transaction. An explicit user choice always wins. Named
// permission profiles are not converted into the older sandbox configuration.
func codexPlanDefaults(plan gatewayplan.ConfigPlan, before map[string]any) gatewayplan.ConfigPlan {
	plan.Edits = append([]gatewayplan.ConfigEdit(nil), plan.Edits...)
	for _, edit := range codexdefaults.Missing(before) {
		plan.Edits = append(plan.Edits, gatewayplan.ConfigEdit{KeyPath: edit.KeyPath, ValueJSON: edit.ValueJSON})
	}
	return plan
}
