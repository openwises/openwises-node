//go:build linux

package ideextensions

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"golang.org/x/sys/unix"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"openwises/platform/internal/legacybrand"
)

var ErrInstallUnavailable = errors.New("OpenWises IDE extension worker unavailable")
var ErrInstallPartial = errors.New("OpenWises IDE extension installation incomplete; inspect failed IDs")

const StartupLegacyID = legacybrand.IDEStartupExtensionID
const StartupCurrentID = "OpenWises.claude-startup"

// LayoutLegacyID is the pre-rename one-time Codex sidebar helper. The default
// installer no longer adds any layout helper, so on update the legacy copy is
// only removed (the view move it made is kept in code-server's own workbench
// state); installing OpenWises.ide-layout instead would re-run the move under
// a fresh marker and override later user layout choices.
const LayoutLegacyID = legacybrand.IDELayoutExtensionID
const extensionWorkerProtocol = "openwises-ide-extensions-v1"
const maxStartupVSIX = 8 << 20

// InstallFiles are already-owned public artifact descriptors and deployment
// manifest data, not executable paths, caller approval or credential input.
type InstallFiles struct {
	Codex, Startup, ClaudeCode                                          *os.File
	CodeServerSHA256, StartupSHA256, ClaudeCodeSHA256, ExpectedUsername string
}

func (InstallFiles) String() string     { return "OpenWisesInstallFiles(redacted)" }
func (f InstallFiles) GoString() string { return f.String() }
func (InstallFiles) MarshalJSON() ([]byte, error) {
	return []byte(`{"type":"OpenWisesInstallFiles"}`), nil
}

type InstallResult struct {
	Protocol       string   `json:"protocol"`
	Attempted      []string `json:"attempted"`
	Installed      []string `json:"installed"`
	Preserved      []string `json:"preserved"`
	Failed         []string `json:"failed"`
	Complete       bool     `json:"complete"`
	CleanupPending bool     `json:"cleanup_pending"`
}
type installEnvironment struct {
	home           string
	uid            int
	approvedDigest string
	run            func(context.Context, ...string) error
	checkCode      func() error
	// common: everyday extensions installed by id after the fixed set,
	// best effort (production only; see CommonExtensions).
	common  []string
	retired []string
	// remoteCLI finds the user's VS Code server CLI for Remote-SSH (nil: skip)
	remoteCLI func() string
}

func validInstallDigest(s string) bool {
	b, e := hex.DecodeString(s)
	return e == nil && len(b) == sha256.Size && s == strings.ToLower(s)
}
func checkCodeServer(digest string) error {
	if !validInstallDigest(digest) {
		return ErrInstallUnavailable
	}
	p, e := filepath.EvalSymlinks("/usr/bin/code-server")
	if e != nil {
		return ErrInstallUnavailable
	}
	f, e := os.OpenFile(p, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return ErrInstallUnavailable
	}
	defer f.Close()
	info, e := f.Stat()
	if e != nil || !info.Mode().IsRegular() || info.Size() > 32<<20 {
		return ErrInstallUnavailable
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != 0 || st.Mode&0022 != 0 || st.Mode&0111 == 0 || st.Nlink != 1 {
		return ErrInstallUnavailable
	}
	raw, e := io.ReadAll(io.LimitReader(f, 32<<20+1))
	if e != nil || len(raw) > 32<<20 {
		return ErrInstallUnavailable
	}
	sum := sha256.Sum256(raw)
	after, e := os.Lstat(p)
	if e != nil || !os.SameFile(info, after) || hex.EncodeToString(sum[:]) != digest {
		return ErrInstallUnavailable
	}
	return nil
}

// CheckExtensionCodeServer validates the fixed installed entry only; its
// deployment's package/dependencies remain trusted assembly, not a new grant.
func CheckExtensionCodeServer(digest string) error { return checkCodeServer(digest) }
func currentInstallEnvironment(digest, expectedUsername string) (installEnvironment, error) {
	uid := os.Geteuid()
	if uid <= 0 {
		return installEnvironment{}, ErrInstallUnavailable
	}
	v, e := user.LookupId(strconv.Itoa(uid))
	if e != nil || !strings.HasPrefix(v.Username, "u_") {
		return installEnvironment{}, ErrInstallUnavailable
	}
	name := strings.TrimPrefix(v.Username, "u_")
	if len(name) < 3 || len(name) > 20 || name != expectedUsername {
		return installEnvironment{}, ErrInstallUnavailable
	}
	for _, r := range name {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '_') {
			return installEnvironment{}, ErrInstallUnavailable
		}
	}
	gid, e := strconv.Atoi(v.Gid)
	if e != nil || gid != os.Getegid() || os.Getenv("HOME") != v.HomeDir {
		return installEnvironment{}, ErrInstallUnavailable
	}
	info, e := os.Lstat(v.HomeDir)
	if e != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
		return installEnvironment{}, ErrInstallUnavailable
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) != uid || int(st.Gid) != gid {
		return installEnvironment{}, ErrInstallUnavailable
	}
	if actual, e := filepath.EvalSymlinks(v.HomeDir); e != nil || actual != v.HomeDir {
		return installEnvironment{}, ErrInstallUnavailable
	}
	// The owned parent creates this dedicated worker group; cancellation may
	// kill the group including this worker and is reported as unknown by parent.
	group, e := syscall.Getpgid(0)
	if e != nil || group != os.Getpid() {
		return installEnvironment{}, ErrInstallUnavailable
	}
	env := installEnvironment{home: v.HomeDir, uid: uid, approvedDigest: ApprovedVSIXSHA256, checkCode: func() error { return checkCodeServer(digest) }, common: CommonExtensions(), retired: RetiredExtensions(), remoteCLI: func() string { return remoteServerCLI(v.HomeDir, uid) }}
	env.run = func(ctx context.Context, args ...string) error {
		if e := env.checkCode(); e != nil {
			return e
		}
		cmd := exec.CommandContext(ctx, "/usr/bin/code-server", args...)
		cmd.Dir = env.home
		cmd.Env = []string{"HOME=" + env.home, "PATH=/usr/bin:/bin", "LANG=C.UTF-8"}
		cmd.Stdout = io.Discard
		cmd.Stderr = io.Discard
		cmd.Cancel = func() error { return syscall.Kill(-os.Getpid(), syscall.SIGKILL) }
		cmd.WaitDelay = time.Second
		if e := cmd.Run(); e != nil {
			return ErrInstallPartial
		}
		return env.checkCode()
	}
	return env, nil
}
func copyInstallArtifact(file *os.File, digest string, max int64) (string, func() error, error) {
	noop := func() error { return nil }
	if file == nil || !validInstallDigest(digest) {
		return "", noop, ErrInstallUnavailable
	}
	flags, flagErr := unix.FcntlInt(file.Fd(), unix.F_GETFL, 0)
	if flagErr != nil || flags&unix.O_ACCMODE != unix.O_RDONLY {
		return "", noop, ErrInstallUnavailable
	}
	info, e := file.Stat()
	if e != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > max {
		return "", noop, ErrInstallUnavailable
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Nlink != 1 || st.Mode&0022 != 0 {
		return "", noop, ErrInstallUnavailable
	}
	dir, e := os.MkdirTemp("", "openwises-ide-extension-")
	if e != nil {
		return "", noop, ErrInstallUnavailable
	}
	path := filepath.Join(dir, "approved.vsix")
	cleanup := func() error {
		a := os.Remove(path)
		if a != nil && !os.IsNotExist(a) {
			return ErrStageCleanup
		}
		b := os.Remove(dir)
		if b != nil && !os.IsNotExist(b) {
			return ErrStageCleanup
		}
		return nil
	}
	out, e := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return "", cleanup, ErrInstallUnavailable
	}
	h := sha256.New()
	n, copyErr := io.Copy(io.MultiWriter(out, h), io.NewSectionReader(file, 0, max+1))
	syncErr := out.Sync()
	closeErr := out.Close()
	after, e := file.Stat()
	if copyErr != nil || syncErr != nil || closeErr != nil || e != nil || n != info.Size() || n > max || !os.SameFile(info, after) || after.Size() != info.Size() || after.ModTime() != info.ModTime() || hex.EncodeToString(h.Sum(nil)) != digest {
		return "", cleanup, ErrInstallUnavailable
	}
	if e = os.Chmod(path, 0400); e != nil {
		return "", cleanup, ErrInstallUnavailable
	}
	return path, cleanup, nil
}
func startupPublisher(path string) (string, error) {
	raw, e := os.ReadFile(path)
	if e != nil || len(raw) > maxStartupVSIX {
		return "", ErrVSIX
	}
	z, e := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if e != nil {
		return "", ErrVSIX
	}
	required := map[string]bool{"extension.vsixmanifest": false, "[Content_Types].xml": false, "extension/package.json": false, "extension/main.js": false, "extension/history.js": false, "extension/history.py": false, "extension/ai-status.js": false, "extension/history-entry.js": false, "extension/history-tree.js": false, "extension/files.js": false}
	// per-language manifest strings (1.6.1): optional, at most once each
	// seat strip and strings (1.7.0, node 1.0.15): optional the same way
	optional := map[string]bool{"extension/package.nls.json": false, "extension/package.nls.zh-cn.json": false, "extension/seat.js": false, "extension/i18n.js": false}
	var manifest, pkg []byte
	for _, f := range z.File {
		if seen, ok := optional[f.Name]; ok {
			if seen || f.UncompressedSize64 > maxStartupVSIX {
				return "", ErrVSIX
			}
			optional[f.Name] = true
			continue
		}
		seen, ok := required[f.Name]
		if !ok || seen || f.UncompressedSize64 > maxStartupVSIX {
			return "", ErrVSIX
		}
		required[f.Name] = true
		if f.Name != "extension.vsixmanifest" && f.Name != "extension/package.json" {
			continue
		}
		r, e := f.Open()
		if e != nil {
			return "", ErrVSIX
		}
		b, e := io.ReadAll(io.LimitReader(r, maxStartupVSIX+1))
		closeErr := r.Close()
		if e != nil || closeErr != nil || len(b) > maxStartupVSIX {
			return "", ErrVSIX
		}
		if f.Name == "extension.vsixmanifest" {
			manifest = b
		} else {
			pkg = b
		}
	}
	for _, found := range required {
		if !found {
			return "", ErrVSIX
		}
	}
	var m struct {
		Identity struct {
			ID        string `xml:"Id,attr"`
			Publisher string `xml:"Publisher,attr"`
			Version   string `xml:"Version,attr"`
		} `xml:"Metadata>Identity"`
	}
	var p struct{ Name, Publisher, Version string }
	if xml.Unmarshal(manifest, &m) != nil || json.Unmarshal(pkg, &p) != nil || m.Identity.ID != "claude-startup" || p.Name != "claude-startup" || p.Publisher != m.Identity.Publisher || p.Version != m.Identity.Version || !startupVersionRe.MatchString(p.Version) || (p.Publisher != legacybrand.IDEPublisher && p.Publisher != "OpenWises") {
		return "", ErrVSIX
	}
	return p.Publisher, nil
}

// readExtensionRegistry reads the user's code-server extensions.json with the
// ownership/size checks the startup install uses. A missing registry is
// (nil, nil); anything unsafe or malformed is ErrInstallationUnavailable.
func readExtensionRegistry(home string) (*pyValue, error) {
	path := filepath.Join(home, ".local/share/code-server/extensions/extensions.json")
	if realpathNonStrict(path, 0) != path {
		return nil, ErrInstallationUnavailable
	}
	f, e := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if os.IsNotExist(e) {
		return nil, nil
	}
	if e != nil {
		return nil, ErrInstallationUnavailable
	}
	defer f.Close()
	info, e := f.Stat()
	if e != nil || !info.Mode().IsRegular() || info.Size() > maxRegistryBytes {
		return nil, ErrInstallationUnavailable
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) != os.Geteuid() || st.Mode&0022 != 0 || st.Nlink != 1 {
		return nil, ErrInstallationUnavailable
	}
	raw, e := io.ReadAll(io.LimitReader(f, maxRegistryBytes+1))
	if e != nil || len(raw) > maxRegistryBytes || intTokenTooLong(string(raw)) {
		return nil, ErrInstallationUnavailable
	}
	v, e := pyLoadsText(string(raw))
	if e != nil || v.kind != pyList {
		return nil, ErrInstallationUnavailable
	}
	return v, nil
}

// legacyLayoutInstalled reports whether the pre-rename legacy-brand.ide-layout
// helper is in the user's registry. An unreadable registry reports false: this
// is clean-up only and never blocks the default installation.
func legacyLayoutInstalled(home string) bool {
	v, e := readExtensionRegistry(home)
	if e != nil || v == nil {
		return false
	}
	for _, row := range v.list {
		if row.kind != pyDict {
			return false
		}
		ident, ok := row.get("identifier")
		if !ok || ident.kind != pyDict {
			continue
		}
		id, ok := ident.get("id")
		if ok && id.kind == pyStr && string(pyLower(id.s)) == strings.ToLower(LayoutLegacyID) {
			return true
		}
	}
	return false
}

// startupCompatible checks the user's code-server registry before the
// startup package of publisher is installed. It reports legacy=true when the
// pre-rename legacy-brand.claude-startup is present and publisher is the current
// OpenWises one: the caller uninstalls it first so the user never keeps two
// copies. Any other foreign or duplicate copy fails closed.
func startupCompatible(home, publisher string) (legacy bool, err error) {
	v, e := readExtensionRegistry(home)
	if e != nil {
		return false, e
	}
	if v == nil {
		return false, nil
	}
	matches, legacies := 0, 0
	for _, row := range v.list {
		if row.kind != pyDict {
			return false, ErrInstallationUnavailable
		}
		ident, ok := row.get("identifier")
		if !ok {
			continue
		}
		if ident.kind != pyDict {
			return false, ErrInstallationUnavailable
		}
		id, ok := ident.get("id")
		if !ok {
			continue
		}
		if id.kind != pyStr {
			return false, ErrInstallationUnavailable
		}
		name := string(pyLower(id.s))
		if name != strings.ToLower(StartupLegacyID) && name != strings.ToLower(StartupCurrentID) {
			continue
		}
		if name == strings.ToLower(publisher+".claude-startup") {
			matches++
		} else if publisher+".claude-startup" == StartupCurrentID && name == strings.ToLower(StartupLegacyID) {
			legacies++
		} else {
			return false, ErrInstallationUnavailable
		}
		if matches > 1 || legacies > 1 {
			return false, ErrInstallationUnavailable
		}
	}
	return legacies == 1, nil
}
func InstallCurrentUser(ctx context.Context, files InstallFiles) (InstallResult, error) {
	env, e := currentInstallEnvironment(files.CodeServerSHA256, files.ExpectedUsername)
	if e != nil {
		return InstallResult{}, e
	}
	return installInEnvironment(ctx, files, env)
}
func installInEnvironment(ctx context.Context, files InstallFiles, env installEnvironment) (InstallResult, error) {
	result := InstallResult{Protocol: extensionWorkerProtocol}
	if env.run == nil || env.checkCode == nil || env.checkCode() != nil {
		return result, ErrInstallUnavailable
	}
	call := func(id string, timeout time.Duration, args ...string) bool {
		result.Attempted = append(result.Attempted, id)
		c, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		return env.run(c, args...) == nil
	}
	// A fresh seat starts from the node's extension template (template_linux.go);
	// every step below still checks and installs what the copy lacks.
	seeded := seedFromTemplate(ctx, env.home, files.CodeServerSHA256)
	for _, id := range DefaultExtensions() {
		if e := ctx.Err(); e != nil {
			return result, ErrInstallPartial
		}
		if id == ClaudeCodeExtensionID && files.ClaudeCodeSHA256 != "" {
			installPinnedClaudeCode(env, files, &result, call)
			continue
		}
		if id != CodexExtensionID {
			if m, _ := filepath.Glob(filepath.Join(env.home, ".local/share/code-server/extensions", strings.ToLower(id)+"-*")); seeded && len(m) > 0 {
				result.Preserved = append(result.Preserved, id)
				continue
			}
			if call(id, 120*time.Second, "--install-extension", id) {
				result.Installed = append(result.Installed, id)
			} else {
				result.Failed = append(result.Failed, id)
			}
			continue
		}
		installed, e := ReadCodexInstallation(env.home)
		if e != nil {
			result.Failed = append(result.Failed, id)
			continue
		}
		plan, e := PlanExtensionInstall(installed.Version, installed.Pinned, false)
		if e != nil {
			result.Failed = append(result.Failed, id)
			continue
		}
		if plan.Action == "preserve" {
			result.Preserved = append(result.Preserved, id)
			continue
		}
		path, cleanup, e := copyInstallArtifact(files.Codex, env.approvedDigest, MaxVSIXBytes)
		if e != nil {
			if cleanup() != nil {
				result.CleanupPending = true
			}
			result.Failed = append(result.Failed, id)
			continue
		}
		ok := call(id, 180*time.Second, "--install-extension", path, "--force")
		if cleanup() != nil {
			result.CleanupPending = true
		}
		after, e := ReadCodexInstallation(env.home)
		if ok && e == nil && after.Version != nil && *after.Version == ApprovedExtensionVersion && after.Pinned {
			result.Installed = append(result.Installed, id)
		} else {
			result.Failed = append(result.Failed, id)
		}
	}
	id := StartupCurrentID
	path, cleanup, e := copyInstallArtifact(files.Startup, files.StartupSHA256, maxStartupVSIX)
	if e == nil {
		publisher, identityErr := startupPublisher(path)
		if identityErr == nil {
			id = publisher + ".claude-startup"
		}
		legacy, compatErr := false, ErrInstallationUnavailable
		if identityErr == nil {
			legacy, compatErr = startupCompatible(env.home, publisher)
		}
		if compatErr == nil {
			// Remove the pre-rename legacy-brand copy first; if that fails, do not
			// install the renamed one next to it.
			if legacy && !call(StartupLegacyID, 60*time.Second, "--uninstall-extension", StartupLegacyID) {
				result.Failed = append(result.Failed, StartupLegacyID, id)
			} else if call(id, 60*time.Second, "--install-extension", path, "--force") {
				result.Installed = append(result.Installed, id)
			} else {
				result.Failed = append(result.Failed, id)
			}
		} else {
			result.Failed = append(result.Failed, id)
		}
		if cleanup() != nil {
			result.CleanupPending = true
		}
	} else {
		if cleanup() != nil {
			result.CleanupPending = true
		}
		result.Failed = append(result.Failed, id)
	}
	if ctx.Err() == nil && legacyLayoutInstalled(env.home) {
		if !call(LayoutLegacyID, 60*time.Second, "--uninstall-extension", LayoutLegacyID) {
			result.Failed = append(result.Failed, LayoutLegacyID)
		}
	}
	// Everyday extensions (owner 2026-11-14): once each, by id from Open VSX;
	// later versions come from extensions.autoUpdate. A failure here never
	// makes the workspace incomplete; the next start tries again.
	installCommon(ctx, env, &result, func(id string, args ...string) bool { return call(id, 120*time.Second, args...) })
	installRemoteSSH(ctx, env, files, &result)
	// No layout install, root updater, IDE restart, managed profile reconfigure
	// or model call. Optional source CodexPlanSetup remains a separate dependency.
	result.Complete = len(result.Failed) == 0 && !result.CleanupPending
	if !result.Complete {
		return result, ErrInstallPartial
	}
	return result, nil
}

// installPinnedClaudeCode keeps the pinned version: an installed copy of
// that version is preserved; any other (or none) is replaced from the
// pinned VSIX. A missing or wrong VSIX fails this id, never falls back
// to the marketplace.
func installPinnedClaudeCode(env installEnvironment, files InstallFiles, result *InstallResult, call func(string, time.Duration, ...string) bool) {
	id := ClaudeCodeExtensionID
	// Preserved only when the pinned copy is the only one: another version next
	// to it (auto-update, a marketplace install) means the pin drifted, so the
	// pinned VSIX is installed again with --force (owner 2026-11-20).
	dirs, _ := filepath.Glob(filepath.Join(env.home, ".local/share/code-server/extensions", strings.ToLower(id)+"-*"))
	pinned, other := false, false
	for _, d := range dirs {
		if strings.HasPrefix(filepath.Base(d), strings.ToLower(id)+"-"+ClaudeCodePinnedVersion+"-") || filepath.Base(d) == strings.ToLower(id)+"-"+ClaudeCodePinnedVersion {
			pinned = true
		} else {
			other = true
		}
	}
	if pinned && !other {
		result.Preserved = append(result.Preserved, id)
		return
	}
	path, cleanup, e := copyInstallArtifact(files.ClaudeCode, files.ClaudeCodeSHA256, MaxVSIXBytes)
	if e != nil {
		if cleanup() != nil {
			result.CleanupPending = true
		}
		result.Failed = append(result.Failed, id)
		return
	}
	if call(id, 300*time.Second, "--install-extension", path, "--force") {
		result.Installed = append(result.Installed, id)
	} else {
		result.Failed = append(result.Failed, id)
	}
	if cleanup() != nil {
		result.CleanupPending = true
	}
}

func installCommon(ctx context.Context, env installEnvironment, result *InstallResult, call func(string, ...string) bool) {
	for _, id := range env.retired {
		if ctx.Err() != nil {
			return
		}
		if m, _ := filepath.Glob(filepath.Join(env.home, ".local/share/code-server/extensions", strings.ToLower(id)+"-*")); len(m) == 0 {
			continue
		}
		// best effort: a failed removal is retried next run, never fatal
		_ = call(id, "--uninstall-extension", id)
	}
	for _, id := range env.common {
		if ctx.Err() != nil {
			return
		}
		if m, _ := filepath.Glob(filepath.Join(env.home, ".local/share/code-server/extensions", strings.ToLower(id)+"-*")); len(m) > 0 {
			continue
		}
		if call(id, "--install-extension", id) {
			result.Installed = append(result.Installed, id)
		}
	}
}

// startupVersionRe accepts every 1.x startup release from 1.4.0 on, so a
// label-only release (1.6.1: per-language manifest strings) needs no new
// root job (2026-11-14).
var startupVersionRe = regexp.MustCompile(`^1\.([4-9]|[1-9][0-9])\.[0-9]+$`)
