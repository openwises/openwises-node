package instanceweb

import "openwises/platform/internal/upstreamauth"

// The Python-oracle goldens recorded the old lifetimes (30-minute admin
// idle, 600-second sign-in flows, no absolute cap); replay them so. The
// 1.0.13 values are checked in TestAdminSessionLifetime1013.
func init() {
	adminIdleSecs, adminAbsoluteSecs = 30*60, 1<<40
	upstreamauth.FlowTTL = 600
}
