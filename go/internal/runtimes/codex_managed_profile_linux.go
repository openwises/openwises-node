//go:build linux

package runtimes

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"openwises/platform/internal/codexnative"
	"openwises/platform/internal/codexownership"
	"openwises/platform/internal/codexprocess"
	"openwises/platform/internal/gatewayplan"
	"openwises/platform/internal/idecodexplan"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"unicode/utf8"
)

// CodexManagedProfileRequest carries an existing own credential from trusted
// assembly; it grants no model, account or process rights. Public assembly
// requires the concrete checked scoped process/installer, never callbacks.
type CodexManagedProfileRequest struct {
	Configuration CodexNativeConfigRequest
	OwnKey        string `json:"-"`
	Artifact      codexprocess.LauncherArtifact
}

func (CodexManagedProfileRequest) String() string     { return "CodexManagedProfileRequest(redacted)" }
func (r CodexManagedProfileRequest) GoString() string { return r.String() }
func (CodexManagedProfileRequest) MarshalJSON() ([]byte, error) {
	return []byte(`{"type":"CodexManagedProfileRequest"}`), nil
}
func validCodexOwnKey(s string) bool {
	if !utf8.ValidString(s) || len(s) < 1 || len(s) > 4096 || strings.TrimSpace(s) != s {
		return false
	}
	for _, r := range s {
		if r < 33 || r == 127 {
			return false
		}
	}
	return true
}
func codexKeyFingerprint(s string) string {
	v := sha256.Sum256([]byte(s))
	return hex.EncodeToString(v[:])
}
func codexProviderFile(key, base string, previous []byte) ([]byte, error) {
	old := map[string]any{}
	if len(previous) > 0 && (json.Unmarshal(previous, &old) != nil || old == nil) {
		return nil, ErrCodexTOML
	}
	own := codexKeyFingerprint(key)
	retained := []string{own}
	seen := map[string]bool{own: true}
	if s, ok := old["key"].(string); ok {
		v := codexKeyFingerprint(s)
		if !seen[v] {
			retained = append(retained, v)
			seen[v] = true
		}
	}
	remaining := map[string]bool{}
	if history, ok := old["managed_key_fingerprints"].([]any); ok {
		for _, v := range history {
			s, ok := v.(string)
			if !ok || len(s) != 64 {
				continue
			}
			if _, e := hex.DecodeString(s); e != nil || s != strings.ToLower(s) {
				continue
			}
			if !seen[s] {
				remaining[s] = true
			}
		}
	}
	sorted := make([]string, 0, len(remaining))
	for s := range remaining {
		sorted = append(sorted, s)
	}
	sort.Strings(sorted)
	for _, s := range sorted {
		if len(retained) == 8 {
			break
		}
		retained = append(retained, s)
	}
	return json.Marshal(map[string]any{"key": key, "base_url": base, "managed_key_fingerprints": retained})
}
func checkCodexScopedRead(s codexnative.Snapshot, p gatewayplan.ConfigPlan) error {
	if !s.Valid() {
		return ErrCodexEffectiveConfig
	}
	layers, e := idecodexplan.DecodeConfigRead(s.RawJSON())
	if e != nil {
		return e
	}
	overlay := idecodexplan.ProviderOverlay{Name: "OpenWises gateway", BaseURL: p.BaseURL, WireAPI: "responses", EnvKey: LegacyCodexScopedEnvKey, RequiresOpenAIAuth: false, SupportsWebsockets: false}
	if e = idecodexplan.CheckLayersAfter(layers, overlay); e != nil {
		return e
	}
	var response struct {
		Config map[string]any `json:"config"`
	}
	if json.Unmarshal(s.RawJSON(), &response) != nil {
		return ErrCodexEffectiveConfig
	}
	return checkCodexPlanValues(response.Config, p)
}

// Private completion cannot be used as a synthetic production factory bypass.
// It writes real fixed files, checks actual native replies, then atomically
// adopts a seal over a fresh locked observation; no ACK implies ownership.
func codexManagedCompletion(ctx context.Context, req CodexManagedProfileRequest, scoped codexNativeOpen, install func(context.Context, *codexLockedFiles) (string, bool, error)) codexNativeCompletion {
	return func(files *codexLockedFiles, plan gatewayplan.ConfigPlan) error {
		if scoped == nil || install == nil || !validCodexOwnKey(req.OwnKey) {
			return ErrCodexScopedLauncherRequired
		}
		previous, _, e := files.read(LegacyCodexProviderPath)
		if e != nil {
			return e
		}
		provider, e := codexProviderFile(req.OwnKey, plan.BaseURL, previous)
		if e != nil {
			return e
		}
		if e = files.write(LegacyCodexProviderPath, provider); e != nil {
			return e
		}
		path, changed, e := install(ctx, files)
		if changed {
			files.noteChanged(LegacyCodexLauncherPath)
		}
		if e != nil {
			return e
		}
		if path != filepath.Join(req.Configuration.Context.Home, LegacyCodexLauncherPath) {
			return ErrCodexNativeBinding
		}
		for _, target := range []string{".local/share/code-server/User/settings.json", ".local/share/code-server/Machine/settings.json"} {
			raw, _, e := files.readOptional(target)
			if e != nil {
				return e
			}
			settings := map[string]json.RawMessage{}
			if len(raw) > 0 && (!utf8.Valid(raw) || json.Unmarshal(raw, &settings) != nil || settings == nil) {
				return ErrCodexTOML
			}
			encodedPath, e := json.Marshal(path)
			if e != nil {
				return ErrCodexTOML
			}
			settings["chatgpt.cliExecutable"] = json.RawMessage(encodedPath)
			updated, e := json.Marshal(settings)
			if e != nil {
				return ErrCodexTOML
			}
			if e = files.write(target, append(updated, '\n')); e != nil {
				return e
			}
		}
		client, e := scoped(ctx)
		if e != nil {
			return e
		}
		defer client.Close()
		read, e := client.ReadConfig(ctx)
		if e != nil {
			return e
		}
		if e = checkCodexScopedRead(read, plan); e != nil {
			return e
		}
		account, e := client.ReadAccount(ctx)
		if e != nil {
			return e
		}
		if e = codexownership.CheckAccountRead(account.RawJSON()); e != nil {
			return e
		}
		if e = client.Close(); e != nil {
			return e
		}
		current, _, e := files.read(CodexConfigPath)
		if e != nil {
			return e
		}
		if !bytes.Equal(current, files.last[CodexConfigPath]) {
			return ErrSettingsConflict
		}
		observed, e := codexownership.ObservePrivateFiles(req.Configuration.Context)
		if e != nil {
			return e
		}
		token, e := req.Configuration.Codec.SealObserved(observed)
		if e != nil {
			return e
		}
		if e = files.write(LegacyCodexMarkerPath, []byte(token)); e != nil {
			return e
		}
		state, e := req.Configuration.Codec.InspectFiles(req.Configuration.Context)
		if e != nil {
			return e
		}
		if state.ConfigurationOwner != "platform" {
			return ErrCodexNativeBinding
		}
		return nil
	}
}

// Source-compatible fixed settings parents may be owner-only-writable0755;
// .codex and all other managed private paths retain the old700 guard.
func codexParentAllowed(i os.FileInfo, uid, gid int, path string) bool {
	if path != ".local/share/code-server/User/settings.json" && path != ".local/share/code-server/Machine/settings.json" {
		return private(i, uid, gid, true)
	}
	st, ok := i.Sys().(*syscall.Stat_t)
	return ok && i.IsDir() && i.Mode()&os.ModeSymlink == 0 && int(st.Uid) == uid && int(st.Gid) == gid && i.Mode().Perm()&0022 == 0
}
