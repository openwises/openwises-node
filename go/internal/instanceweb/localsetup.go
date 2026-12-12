package instanceweb

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"net/http"
	"strconv"
	"strings"
)

// Local setup (owner 2026-11-11): one command, run on the user's own
// computer, writes the SSH connection to the cloud workspace into
// ~/.ssh/config (Host openwises, a marked block that a re-run replaces) and,
// when VS Code's `code` command exists, installs the OpenWises Sync folder
// sync extension and presets its SSH host to that alias. Without `code` the
// extension step is skipped silently.
//
//	GET /local-setup.sh                   Mac / Linux / Git Bash (sh)
//	GET /local-setup.ps1                  Windows PowerShell
//	GET /local-setup/openwises-sync.pkg   the extension package
//
// The scripts and the package are public and carry no account data: the
// portal shows the command with the user's SSH user, host and port as
// arguments. The package is checked against its sha256 (baked into the
// scripts from the embedded bytes) before it is installed.
//
// The package is extensions/openwises-sync at dc958cd, built by
// scripts/build_sync_extension_package.sh (deterministic: git archive
// timestamps, TZ=UTC); localsetup/SOURCE.txt records the source tree and
// sha256, pinned by TestLocalSetupPackagePinned.

//go:embed localsetup/openwises-sync.pkg
var syncPackage []byte

//go:embed localsetup/local-setup.sh
var localSetupSh string

//go:embed localsetup/local-setup.ps1
var localSetupPs1 string

const (
	localSetupShPath  = "/local-setup.sh"
	localSetupPs1Path = "/local-setup.ps1"
	syncPackagePath   = "/local-setup/openwises-sync.pkg"
)

func syncPackageSHA256() string {
	sum := sha256.Sum256(syncPackage)
	return hex.EncodeToString(sum[:])
}

func init() {
	registerRoutes(
		route{methods("GET"), exact(localSetupShPath), (*App).localSetupScriptSh},
		route{methods("GET"), exact(localSetupPs1Path), (*App).localSetupScriptPs1},
		route{methods("GET"), exact(syncPackagePath), (*App).localSetupPackage},
	)
}

func (a *App) localSetupScript(tmpl string) *response {
	base := strings.TrimRight(a.Settings.BaseURL, "/")
	body := strings.NewReplacer("@PKG_URL@", base+syncPackagePath, "@PKG_SHA256@", syncPackageSHA256()).Replace(tmpl)
	resp := newResponse(200)
	resp.header.Set("Content-Type", "text/plain; charset=utf-8")
	resp.header.Set("Cache-Control", "no-cache")
	resp.header.Set("X-Content-Type-Options", "nosniff")
	resp.body = []byte(body)
	return resp
}

func (a *App) localSetupScriptSh(_ http.ResponseWriter, _ *http.Request, _ map[string]string) (*response, error) {
	return a.localSetupScript(localSetupSh), nil
}

func (a *App) localSetupScriptPs1(_ http.ResponseWriter, _ *http.Request, _ map[string]string) (*response, error) {
	return a.localSetupScript(localSetupPs1), nil
}

func (a *App) localSetupPackage(_ http.ResponseWriter, _ *http.Request, _ map[string]string) (*response, error) {
	resp := newResponse(200)
	resp.header.Set("Content-Type", "application/octet-stream")
	resp.header.Set("Cache-Control", "no-cache")
	resp.header.Set("X-Content-Type-Options", "nosniff")
	resp.body = syncPackage
	return resp, nil
}

// localSetupCommands are the portal's one-line commands (sh and PowerShell)
// for this user; "" when the SSH address is not usable.
func (a *App) localSetupCommands(sshUser string) (sh, ps string) {
	s := a.Settings
	host := sshHostValid(s.SSHHost)
	base := strings.TrimRight(s.BaseURL, "/")
	if host == "" || !sysUsername.MatchString(sshUser) || s.SSHPort < 1 || s.SSHPort > 65535 ||
		!(strings.HasPrefix(base, "https://") || strings.HasPrefix(base, "http://")) || strings.ContainsAny(base, "'\"` ;&|$\\") {
		return "", ""
	}
	port := strconv.Itoa(s.SSHPort)
	sh = "curl -fsSL '" + base + localSetupShPath + "' | sh -s -- " + sshUser + " " + host + " " + port
	ps = "& ([scriptblock]::Create((irm '" + base + localSetupPs1Path + "'))) " + sshUser + " " + host + " " + port
	return sh, ps
}
