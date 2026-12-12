//go:build linux

package runtimes

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"strings"
	"unicode/utf8"

	toml "github.com/pelletier/go-toml/v2"
	"openwises/platform/internal/codexownership"
	"openwises/platform/internal/gatewayplan"
)

// These identifiers belong to the existing native protocol and sealed
// ownership contract. They are compatibility names, not new branding.
const (
	CodexConfigPath         = ".codex/config.toml"
	LegacyCodexAuthPath     = ".codex/auth.json"
	LegacyCodexMarkerPath   = ".codex/openwises/managed.json"
	LegacyCodexProviderPath = ".codex/openwises/provider.json"
	LegacyCodexLauncherPath = ".codex/openwises/launcher.py"
	LegacyCodexProviderID   = gatewayplan.ProviderID
	LegacyCodexScopedEnvKey = gatewayplan.ScopedEnvKey
)

var (
	ErrCodexTOML         = errors.New("runtimes: invalid or unsupported Codex TOML")
	ErrCodexPreservation = errors.New("runtimes: nonmanaged Codex settings would change")
)

// CodexConfigFileRequest is service-supplied file configuration data, not
// entitlement or native capability evidence. MarkerVerdict is the existing
// opaque type: no verified producer or proof token is added here. Thus an
// existing managed marker remains denied without its real service verifier.
type CodexConfigFileRequest struct {
	Root                      string
	OwnerUID, OwnerGID        int
	GatewayPublicURL, Model   string
	PermittedModels           []string
	ProviderSupportsResponses bool
	MarkerVerdict             codexownership.MarkerVerdict
	WorkspaceGatewayURL       string // in-machine proxy address; "" = public URL
}

func (CodexConfigFileRequest) String() string     { return "CodexConfigFileRequest(redacted)" }
func (r CodexConfigFileRequest) GoString() string { return r.String() }

func decodeCodexTOML(raw []byte) (map[string]any, error) {
	if len(raw) > MaxSettingsBytes || !utf8.Valid(raw) {
		return nil, ErrCodexTOML
	}
	v := map[string]any{}
	if err := toml.Unmarshal(raw, &v); err != nil {
		return nil, ErrCodexTOML
	}
	return v, nil
}

// codexObservedFile reads only explicit injected-root files. Auth/marker/
// provider/launcher presence checks never read credential contents.
func codexObservedFile(req CodexConfigFileRequest, path string, contents bool) ([]byte, bool, error) {
	info, err := os.Lstat(req.Root)
	if err != nil {
		return nil, false, err
	}
	if !private(info, req.OwnerUID, req.OwnerGID, true) {
		return nil, false, ErrSettingsOwnership
	}
	root, err := os.OpenRoot(req.Root)
	if err != nil {
		return nil, false, err
	}
	defer root.Close()
	info, err = root.Stat(".")
	if err != nil {
		return nil, false, err
	}
	if !private(info, req.OwnerUID, req.OwnerGID, true) {
		return nil, false, ErrSettingsOwnership
	}
	parent := root
	var opened []*os.Root
	defer func() {
		for i := len(opened) - 1; i >= 0; i-- {
			opened[i].Close()
		}
	}()
	parts := strings.Split(path, "/")
	for _, part := range parts[:len(parts)-1] {
		info, err = parent.Lstat(part)
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		if err != nil {
			return nil, false, err
		}
		if !private(info, req.OwnerUID, req.OwnerGID, true) {
			return nil, false, ErrSettingsOwnership
		}
		next, e := parent.OpenRoot(part)
		if e != nil {
			return nil, false, e
		}
		opened = append(opened, next)
		parent = next
		info, err = parent.Stat(".")
		if err != nil {
			return nil, false, err
		}
		if !private(info, req.OwnerUID, req.OwnerGID, true) {
			return nil, false, ErrSettingsOwnership
		}
	}
	name := parts[len(parts)-1]
	info, err = parent.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if !contents {
		// Even a symlink or nonprivate auth file is personal state, not permission
		// to replace it. For other files, fail closed on unsafe metadata.
		if path == LegacyCodexAuthPath {
			return nil, true, nil
		}
		if !private(info, req.OwnerUID, req.OwnerGID, false) {
			return nil, false, ErrSettingsOwnership
		}
		if path == LegacyCodexMarkerPath {
			return nil, info.Size() > 0, nil
		}
		return nil, true, nil
	}
	return readSettings(parent, name, req.OwnerUID, req.OwnerGID)
}

func codexFileFacts(req CodexConfigFileRequest, raw []byte) (gatewayplan.ExistingState, map[string]any, error) {
	_, auth, err := codexObservedFile(req, LegacyCodexAuthPath, false)
	if err != nil {
		return gatewayplan.ExistingState{}, nil, err
	}
	if auth {
		state, e := codexownership.Existing(codexownership.Facts{Config: []byte(`{}`), AuthFilePresent: true}, req.MarkerVerdict)
		return state, nil, e
	}
	config, err := decodeCodexTOML(raw)
	if err != nil {
		return gatewayplan.ExistingState{}, nil, err
	}
	// Only the existing helper's decision surface is encoded as JSON. Unknown
	// TOML values (dates, multiline strings, quoted keys) stay in the real map.
	surface := map[string]any{}
	for _, key := range []string{"model", "model_provider", "model_providers", "profile", "profiles", "cli_auth_credentials_store"} {
		if value, ok := config[key]; ok {
			surface[key] = value
		}
	}
	encoded, err := json.Marshal(surface)
	if err != nil {
		return gatewayplan.ExistingState{}, nil, ErrCodexTOML
	}
	facts := codexownership.Facts{Config: encoded}
	for _, item := range []struct {
		path string
		dst  *bool
	}{{LegacyCodexMarkerPath, &facts.MarkerPresent}, {LegacyCodexProviderPath, &facts.ProviderFilePresent}, {LegacyCodexLauncherPath, &facts.LauncherFilePresent}} {
		_, present, e := codexObservedFile(req, item.path, false)
		if e != nil {
			return gatewayplan.ExistingState{}, nil, e
		}
		*item.dst = present
	}
	state, err := codexownership.Existing(facts, req.MarkerVerdict)
	return state, config, err
}

func codexOther(config map[string]any) map[string]any {
	other := map[string]any{}
	for key, value := range config {
		if key != "model" && key != "model_provider" && key != "model_providers" {
			other[key] = value
		}
	}
	providers := map[string]any{}
	if existing, ok := config["model_providers"].(map[string]any); ok {
		for key, value := range existing {
			if key != LegacyCodexProviderID {
				providers[key] = value
			}
		}
	}
	other["model_providers"] = providers
	return other
}

// ApplyCodexConfigFile is the real single-file filesystem adapter. It uses
// the pinned TOML parser/encoder and existing ownership/gateway helpers, then
// verifies nonmanaged values after a real TOML round trip before atomic CAS
// replacement. Comments/formatting may be re-encoded; values and foreign
// providers cannot be dropped. It writes no key, launcher or marker and does
// not call native RPC. Full runtime activation still needs the real native
// protocol and service-sealed marker integration; configured_only is a file
// fact, never a verified native session or proof of platform ownership.
func ApplyCodexConfigFile(req CodexConfigFileRequest) (SettingsWrite, error) {
	if !validSettingsPath(req.Root, CodexConfigPath) || req.OwnerUID < 0 || req.OwnerGID < 0 {
		return SettingsWrite{}, ErrSettingsPath
	}
	_, auth, authErr := codexObservedFile(req, LegacyCodexAuthPath, false)
	if authErr != nil {
		return SettingsWrite{}, authErr
	}
	if auth {
		_, e := codexownership.Existing(codexownership.Facts{Config: []byte(`{}`), AuthFilePresent: true}, req.MarkerVerdict)
		return SettingsWrite{}, e
	}
	before, existed, err := codexObservedFile(req, CodexConfigPath, true)
	if err != nil {
		return SettingsWrite{}, err
	}
	build := func(raw []byte) ([]byte, error) {
		state, config, err := codexFileFacts(req, raw)
		if err != nil {
			return nil, err
		}
		plan, err := gatewayplan.Plan(gatewayplan.Request{GatewayPublicURL: req.GatewayPublicURL, Model: req.Model, PermittedModels: req.PermittedModels, Existing: &state, ProviderSupportsResponses: req.ProviderSupportsResponses, WorkspaceGatewayURL: req.WorkspaceGatewayURL})
		if err != nil {
			return nil, err
		}
		plan = codexPlanDefaults(plan, config)
		after, err := plannedCodexMap(config, plan)
		if err != nil {
			return nil, err
		}
		output, err := toml.Marshal(after)
		if err != nil {
			return nil, ErrCodexTOML
		}
		roundtrip, err := decodeCodexTOML(output)
		if err != nil {
			return nil, err
		}
		if !reflect.DeepEqual(codexOther(after), codexOther(roundtrip)) {
			return nil, ErrCodexPreservation
		}
		return bytes.TrimSuffix(output, []byte("\n")), nil
	}
	if _, err = build(before); err != nil {
		return SettingsWrite{}, err
	}
	return applySettingsJSON(ClaudeSettingsRequest{Root: req.Root, RelativePath: CodexConfigPath, OwnerUID: req.OwnerUID, OwnerGID: req.OwnerGID}, func(_ []byte) ([]byte, error) {
		fresh, present, e := codexObservedFile(req, CodexConfigPath, true)
		if e != nil {
			return nil, e
		}
		if present != existed || !bytes.Equal(fresh, before) {
			return nil, ErrSettingsConflict
		}
		return build(fresh)
	})
}
