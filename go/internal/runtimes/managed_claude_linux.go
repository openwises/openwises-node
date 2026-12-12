//go:build linux

package runtimes

import (
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"unicode"
	"unicode/utf8"

	"openwises/platform/internal/claudesettings"
)

const (
	ClaudeGlobalSettings  = ".claude.json"
	ClaudeUserSettings    = ".local/share/code-server/User/settings.json"
	ClaudeNativeSettings  = ".claude/settings.json"
	ClaudeMachineSettings = ".local/share/code-server/Machine/settings.json"
)

var ErrManagedClaudeInput = errors.New("runtimes: explicit managed Linux Claude inputs required")

// ManagedClaudeProfileRequest is data supplied by an authorized caller.
// It never looks up accounts, decrypts or generates credentials, discovers a
// home, or makes client/remote plans applicable to the managed server.
type ManagedClaudeProfileRequest struct {
	Root               string
	OwnerUID, OwnerGID int
	OwnKey, BaseURL    string
}

func (ManagedClaudeProfileRequest) String() string     { return "ManagedClaudeProfileRequest(redacted)" }
func (r ManagedClaudeProfileRequest) GoString() string { return r.String() }

// A non-nil error may follow earlier replacements. ChangedPaths includes a
// path even if its post-rename sync failed; CompletedPaths only counts nil
// errors. This is deliberately not a multi-file atomic transaction.
type ManagedClaudeProfileResult struct {
	Status                       string
	ChangedPaths, CompletedPaths []string
}

// profileRead performs no writes, including no lock/parent creation.
func profileRead(req ClaudeSettingsRequest) ([]byte, error) {
	info, err := os.Lstat(req.Root)
	if err != nil {
		return nil, err
	}
	if !private(info, req.OwnerUID, req.OwnerGID, true) {
		return nil, ErrSettingsOwnership
	}
	root, err := os.OpenRoot(req.Root)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	info, err = root.Stat(".")
	if err != nil {
		return nil, err
	}
	if !private(info, req.OwnerUID, req.OwnerGID, true) {
		return nil, ErrSettingsOwnership
	}
	parent := root
	var opened []*os.Root
	defer func() {
		for i := len(opened) - 1; i >= 0; i-- {
			opened[i].Close()
		}
	}()
	parts := strings.Split(req.RelativePath, "/")
	for _, part := range parts[:len(parts)-1] {
		info, err = parent.Lstat(part)
		if errors.Is(err, os.ErrNotExist) {
			return []byte(`{}`), nil
		}
		if err != nil {
			return nil, err
		}
		if !private(info, req.OwnerUID, req.OwnerGID, true) {
			return nil, ErrSettingsOwnership
		}
		next, err := parent.OpenRoot(part)
		if err != nil {
			return nil, err
		}
		opened = append(opened, next)
		parent = next
		info, err = parent.Stat(".")
		if err != nil {
			return nil, err
		}
		if !private(info, req.OwnerUID, req.OwnerGID, true) {
			return nil, ErrSettingsOwnership
		}
	}
	b, exists, err := readSettings(parent, parts[len(parts)-1], req.OwnerUID, req.OwnerGID)
	if err != nil {
		return nil, err
	}
	if !exists {
		return []byte(`{}`), nil
	}
	return b, nil
}

// PreflightManagedClaudeProfile is a read-only gate for the service to
// call before decrypting an existing key. It creates no directories/locks,
// reads only the four explicit managed settings targets, and returns no data.
func PreflightManagedClaudeProfile(root string, uid, gid int) error {
	if uid < 0 || gid < 0 || !validSettingsPath(root, ClaudeGlobalSettings) {
		return ErrManagedClaudeInput
	}
	paths := []string{ClaudeGlobalSettings, ClaudeUserSettings, ClaudeNativeSettings, ClaudeMachineSettings}
	for i, path := range paths {
		before, err := profileRead(ClaudeSettingsRequest{Root: root, RelativePath: path, OwnerUID: uid, OwnerGID: gid})
		if err != nil {
			return err
		}
		if i == 0 {
			if err = claudesettings.ValidateKeyRecognition(before); err != nil {
				return err
			}
		} else {
			mode := claudesettings.ModeExtension
			if i == 2 {
				mode = claudesettings.ModeNative
			}
			if _, err = claudesettings.Merge(before, nil, mode); err != nil {
				return err
			}
		}
	}
	return nil
}

// ApplyManagedClaudeProfile follows configure_gateway: global recognition
// FIRST, User extension settings, native settings, then Machine extension
// settings. All input, existing JSON, ownership and global rejection checks
// precede the first write. Each later actual write rechecks fresh content.
// Same-UID external edits still need the shared writer lock, as documented
// by ApplyClaudeSettings. No native/extension acceptance is claimed.
func ApplyManagedClaudeProfile(req ManagedClaudeProfileRequest) (ManagedClaudeProfileResult, error) {
	return applyManagedClaudeProfile(req, applySettingsJSON)
}

func applyManagedClaudeProfile(req ManagedClaudeProfileRequest, write func(ClaudeSettingsRequest, func([]byte) ([]byte, error)) (SettingsWrite, error)) (ManagedClaudeProfileResult, error) {
	var out ManagedClaudeProfileResult
	if req.OwnerUID < 0 || req.OwnerGID < 0 || !validSettingsPath(req.Root, ClaudeGlobalSettings) || !utf8.ValidString(req.BaseURL) || strings.IndexFunc(req.BaseURL, unicode.IsControl) >= 0 {
		return out, ErrManagedClaudeInput
	}
	u, err := url.Parse(req.BaseURL)
	if err != nil || u.Host == "" || u.Hostname() == "" || (u.Scheme != "https" && u.Scheme != "http") || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.ForceQuery {
		return out, ErrManagedClaudeInput
	}
	base := strings.TrimRight(req.BaseURL, "/")
	// DISABLE_AUTOUPDATER: the node pins Claude Code (owner 2026-11-20, the pilot node
	// seats had self-updated to 2.1.325/2.1.329); also for the IDE-launched CLI.
	managed := []claudesettings.EnvVar{{Name: "ANTHROPIC_BASE_URL", Value: base}, {Name: "ANTHROPIC_API_KEY", Value: req.OwnKey}, {Name: "DISABLE_AUTOUPDATER", Value: "1"}}
	paths := []string{ClaudeGlobalSettings, ClaudeUserSettings, ClaudeNativeSettings, ClaudeMachineSettings}
	transforms := make([]func([]byte) ([]byte, error), 4)
	workspace := filepath.Join(req.Root, "workspace")
	transforms[0] = func(b []byte) ([]byte, error) {
		b, err := claudesettings.RecognizeKey(b, req.OwnKey)
		if err != nil {
			return nil, err
		}
		if b, err = claudesettings.TrustProject(b, workspace); err != nil {
			return nil, err
		}
		// No first-run screens for a seat (1.0.13, onboarding.go).
		return claudesettings.SeedOnboarding(b)
	}
	for i := 1; i < 4; i++ {
		mode := claudesettings.ModeExtension
		permission := claudesettings.ExtensionPermissionDefault
		if i == 2 {
			mode = claudesettings.ModeNative
			permission = claudesettings.NativePermissionDefault
		}
		transforms[i] = func(b []byte) ([]byte, error) {
			b, err := claudesettings.Merge(b, managed, mode)
			if err != nil {
				return nil, err
			}
			return permission(b)
		}
	}
	requests := make([]ClaudeSettingsRequest, 4)
	// Validate key/mode/data without first creating any object.
	for i, path := range paths {
		requests[i] = ClaudeSettingsRequest{Root: req.Root, RelativePath: path, OwnerUID: req.OwnerUID, OwnerGID: req.OwnerGID}
		if _, err = transforms[i]([]byte(`{}`)); err != nil {
			return out, err
		}
	}
	// Global rejection is encountered before even reading other profile files.
	for i := range paths {
		before, e := profileRead(requests[i])
		if e != nil {
			return out, e
		}
		after, e := transforms[i](before)
		if e != nil {
			return out, e
		}
		if len(after)+1 > MaxSettingsBytes {
			return out, ErrSettingsSize
		}
	}
	for i, path := range paths {
		result, e := write(requests[i], transforms[i])
		if result.Changed {
			out.ChangedPaths = append(out.ChangedPaths, path)
		}
		if e != nil {
			return out, e
		}
		out.CompletedPaths = append(out.CompletedPaths, path)
	}
	out.Status = "configured_only"
	return out, nil
}
