// Package ideextensions is the Go port (Q41.a) of the pure, source-testable
// parts of platform/app/ide_extensions.py and codex_config's extension install
// plan: default extension IDs, the new-IDE "seed disabled" state transform and
// its private state.vscdb application, the two bundled VSIX packages, and the
// validated non-secret worker context. It executes no sudo, systemd-run or
// code-server process and never touches another user's IDE state; that
// execution seam is Q41.b. Pure plan success is not installation, user
// entitlement or a verified runtime.
package ideextensions

import (
	"errors"
	"regexp"
)

var defaultExtensions = []string{
	"MS-CEINTL.vscode-language-pack-zh-hans",
	"openai.chatgpt",
	"Anthropic.claude-code",
}

// commonExtensions are everyday tools for every workspace (owner
// 2026-11-14), all on Open VSX. Installed after the fixed defaults, best
// effort, latest version (extensions.autoUpdate keeps them current).
var commonExtensions = []string{
	"dbaeumer.vscode-eslint",
	"esbenp.prettier-vscode",
	"redhat.vscode-yaml",
	"shd101wyy.markdown-preview-enhanced",
	"golang.go",
}

// retiredExtensions were common defaults until owner 2026-11-14 (too heavy
// for the extension host on small nodes); the next extensions run removes
// them from existing workspaces.
var retiredExtensions = []string{
	"ms-python.python",
	"ms-toolsai.jupyter",
	"eamodio.gitlens",
	"ms-azuretools.vscode-docker",
}

// RetiredExtensions returns a copy of retiredExtensions.
func RetiredExtensions() []string { return append([]string(nil), retiredExtensions...) }

// CommonExtensions returns a copy of commonExtensions.
func CommonExtensions() []string { return append([]string(nil), commonExtensions...) }

// DefaultExtensions returns a copy of the source DEFAULT_EXTENSIONS tuple.
func DefaultExtensions() []string { return append([]string(nil), defaultExtensions...) }

// Claude Code is pinned like the startup VSIX (owner 2026-11-14): the
// extensions job passes the cached VSIX whose sha256 the job configuration
// names (claude_code_sha256), so a run never switches a live workspace to
// whatever Open VSX has today. Changing the version = new cache file, new
// constant, new configuration sha.
const (
	ClaudeCodeExtensionID   = "Anthropic.claude-code"
	ClaudeCodePinnedVersion = "2.1.323"
	ClaudeCodeCacheName     = "anthropic.claude-code-" + ClaudeCodePinnedVersion + "-linux-x64.vsix"
)

const (
	CodexExtensionID         = "openai.chatgpt"
	ApprovedExtensionVersion = "26.1007.21434"
	ApprovedVSIXSHA256       = "906e5732c4ef39360afca08342b819678b684214cebec09386fce223fd2f3656"
)

// ErrInvalidMetadata is CodexConfigError('Invalid installed extension metadata').
var ErrInvalidMetadata = errors.New("Invalid installed extension metadata")

// InstallPlan mirrors codex_config.CodexInstallPlan.
type InstallPlan struct {
	Action                  string
	Reason                  string
	ExtensionID             string
	Version                 string
	ExpectedVSIXSHA256      string
	ChangesGlobalAutoUpdate bool
}

// Python re.fullmatch(r'\d+(?:\.\d+){1,3}') with Unicode \d (category Nd).
var installedVersionRE = regexp.MustCompile(`^\p{Nd}+(?:\.\p{Nd}+){1,3}$`)

func plan(action, reason string) InstallPlan {
	return InstallPlan{Action: action, Reason: reason, ExtensionID: CodexExtensionID, Version: ApprovedExtensionVersion,
		ExpectedVSIXSHA256: ApprovedVSIXSHA256}
}

// PlanExtensionInstall mirrors plan_extension_install: a native per-extension
// pin is preserved, an unverified artifact is blocked, and an unversioned
// marketplace ID is never returned. Non-string versions and non-bool flags of
// the Python signature are excluded by the Go types.
func PlanExtensionInstall(installedVersion *string, pinned, artifactVerified bool) (InstallPlan, error) {
	if installedVersion != nil && !installedVersionRE.MatchString(*installedVersion) {
		return InstallPlan{}, ErrInvalidMetadata
	}
	if installedVersion != nil && pinned {
		return plan("preserve", "existing_extension_pin"), nil
	}
	if !artifactVerified {
		return plan("blocked", "approved_official_artifact_required"), nil
	}
	return plan("install_verified_vsix", "approved_version_with_native_pin"), nil
}
