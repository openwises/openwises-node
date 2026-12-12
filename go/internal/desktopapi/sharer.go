package desktopapi

// Desktop 「成为分享者」 steps (-15c2, contract with Desktop 0.3.27+): the
// signed-in owner reads its nodes, builds and publishes plans and starts
// the node's upstream sign-in from the app (docs/desktop-api.md §9).

// ScopeNodesManage lets a sign-in manage the account's own nodes: the
// sharer summary, plans and the upstream sign-in state. Like nodes:install
// it is not asked for by name: grants holding the original default set
// gain it on their next refresh (upgradeScope).
const ScopeNodesManage = "nodes:manage"

// Sharer endpoint limits (per sign-in and minute), next to the global
// APILimit.
const (
	SharerReadLimit  = 60 // GET sharer / plans / suggest / upstream status
	SharerWriteLimit = 10 // POST plans / publish / upstream start
)

func init() {
	KnownScopes = append(KnownScopes, ScopeNodesManage)
	upgradeScopes = append(upgradeScopes, ScopeNodesManage)
}
