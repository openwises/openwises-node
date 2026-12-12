package desktopapi

// Desktop 「成为分享者 → 在这台电脑上部署节点」 (owner 2026-11-21): a
// signed-in Desktop app asks the centre for the host installer hashes
// (check / remove) and, to install, for a single-use node install code,
// the same one the user centre's 「生成安装命令」 makes.

// ScopeNodeInstall lets a sign-in create node install codes for its own
// account. Grants holding the original default set gain it on their next
// refresh (see upgradeScope), like web:handoff.
const ScopeNodeInstall = "nodes:install"

// Node install endpoints (under APIPrefix) and limits.
const (
	NodeInstallCodeAPI  = "nodes/install-code" // POST
	NodeHostScriptsAPI  = "nodes/host-scripts" // GET
	NodeInstallLimit    = 5                    // install codes per minute per sign-in
	NodeHostScriptLimit = 30                   // hash look-ups per minute per sign-in
)

// ErrNodeInstallOff: the centre serves no node installer right now.
var ErrNodeInstallOff = &Error{"node_install_off", 404, "暂时无法安装节点，请稍后再试。", "Node installation is not available right now. Try again later."}
