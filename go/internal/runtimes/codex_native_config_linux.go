//go:build linux

package runtimes

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strconv"

	toml "github.com/pelletier/go-toml/v2"
	"openwises/platform/internal/codexnative"
	"openwises/platform/internal/codexownership"
	"openwises/platform/internal/codexprocess"
	"openwises/platform/internal/gatewayplan"
	"openwises/platform/internal/idecodexplan"
)

var (
	ErrCodexNativeBinding          = errors.New("runtimes: checked native identity does not match scoped files")
	ErrCodexEffectiveConfig        = errors.New("runtimes: native and file configuration readback does not match")
	ErrCodexScopedLauncherRequired = errors.New("runtimes: scoped launcher and account verification remain required before profile sealing")
)

// CodexNativeConfigRequest is trusted assembly data. Factory is concrete:
// production cannot replace checked SQL/OS/executable binding with a bool or
// arbitrary native stream. Codec uses the existing service key, never a grant.
// This is a concrete config transaction, not yet complete launcher activation.
type CodexNativeConfigRequest struct {
	Context                   codexownership.FileContext
	Codec                     *codexownership.ServiceMarkerCodec
	Factory                   *codexprocess.Factory
	GatewayPublicURL, Model   string
	PermittedModels           []string
	ProviderSupportsResponses bool
	WorkspaceGatewayURL       string // in-machine proxy address; "" = public URL
}

func (CodexNativeConfigRequest) String() string     { return "CodexNativeConfigRequest(redacted)" }
func (r CodexNativeConfigRequest) GoString() string { return r.String() }
func (CodexNativeConfigRequest) MarshalJSON() ([]byte, error) {
	return []byte(`{"type":"CodexNativeConfigRequest"}`), nil
}

// NativeConfigWrite reports actual config-only progress. It is never a sealed
// profile/credential/native-inference claim. Partial writes and unknown native
// outcomes are explicit; callers must not automatically replay or adopt them.
type NativeConfigWrite struct {
	Status         string
	ChangedPaths   []string
	OutcomeUnknown bool
}

// ApplyCodexNativeConfiguration performs actual private filesystem/bootstrap,
// checked process initialize/read, read-derived version-bound write and fresh
// process + filesystem semantic/effective readback. Full-profile sealing is
// deliberately NOT exposed until the actual scoped launcher exists.
func ApplyCodexNativeConfiguration(ctx context.Context, req CodexNativeConfigRequest) (NativeConfigWrite, error) {
	id, e := strconv.ParseInt(req.Context.OwnerID, 10, 64)
	if e != nil || id <= 0 || req.Factory == nil || req.Codec == nil {
		return NativeConfigWrite{}, ErrCodexNativeBinding
	}
	open := func(ctx context.Context) (*codexnative.Client, error) {
		c, i, e := req.Factory.StartClient(ctx, id)
		if e != nil {
			return nil, e
		}
		if i.AccountID() != id || i.SystemUser() != req.Context.Sysuser || i.Home() != req.Context.Home || int(i.UID()) != req.Context.UID || int(i.GID()) != req.Context.GID || i.BinaryDevice() == 0 || i.BinaryInode() == 0 {
			c.Close()
			return nil, ErrCodexNativeBinding
		}
		return c, nil
	}
	return applyCodexNativeConfiguration(ctx, req, open)
}

type codexNativeOpen func(context.Context) (*codexnative.Client, error)

func codexPlan(req CodexNativeConfigRequest, state gatewayplan.ExistingState) (gatewayplan.ConfigPlan, error) {
	p, e := gatewayplan.Plan(gatewayplan.Request{GatewayPublicURL: req.GatewayPublicURL, Model: req.Model, PermittedModels: req.PermittedModels, Existing: &state, ProviderSupportsResponses: req.ProviderSupportsResponses, WorkspaceGatewayURL: req.WorkspaceGatewayURL})
	if e != nil {
		return p, e
	}
	// Presentation delta only; legacy provider/env protocol names stay intact.
	for n, edit := range p.Edits {
		if edit.KeyPath == "model_providers."+LegacyCodexProviderID {
			var v map[string]any
			if json.Unmarshal([]byte(edit.ValueJSON), &v) != nil {
				return p, ErrCodexTOML
			}
			v["name"] = "OpenWises gateway"
			raw, _ := json.Marshal(v)
			p.Edits[n].ValueJSON = string(raw)
		}
	}
	return p, nil
}
func plannedCodexMap(before map[string]any, plan gatewayplan.ConfigPlan) (map[string]any, error) {
	after := map[string]any{}
	for k, v := range before {
		after[k] = v
	}
	providers := map[string]any{}
	if old, ok := before["model_providers"].(map[string]any); ok {
		for k, v := range old {
			providers[k] = v
		}
	}
	for _, edit := range plan.Edits {
		var v any
		if json.Unmarshal([]byte(edit.ValueJSON), &v) != nil {
			return nil, ErrCodexTOML
		}
		switch edit.KeyPath {
		case "model", "model_provider", "web_search", "approval_policy", "sandbox_mode":
			after[edit.KeyPath] = v
		case "sandbox_workspace_write.network_access":
			settings := map[string]any{}
			if old, exists := after["sandbox_workspace_write"]; exists {
				values, valid := old.(map[string]any)
				if !valid {
					return nil, ErrCodexTOML
				}
				for key, value := range values {
					settings[key] = value
				}
			}
			settings["network_access"] = v
			after["sandbox_workspace_write"] = settings
		case "model_providers." + LegacyCodexProviderID:
			providers[LegacyCodexProviderID] = v
			after["model_providers"] = providers
		default:
			return nil, ErrCodexTOML
		}
	}
	return after, nil
}
func checkCodexNativeRead(snapshot codexnative.Snapshot, plan *gatewayplan.ConfigPlan) error {
	if !snapshot.Valid() {
		return ErrCodexEffectiveConfig
	}
	layers, e := idecodexplan.DecodeConfigRead(snapshot.RawJSON())
	if e != nil {
		return e
	}
	if e = idecodexplan.CheckLayersBefore(layers); e != nil {
		return e
	}
	if plan == nil {
		return nil
	}
	var response struct {
		Config map[string]any `json:"config"`
	}
	if json.Unmarshal(snapshot.RawJSON(), &response) != nil {
		return ErrCodexEffectiveConfig
	}
	return checkCodexPlanValues(response.Config, *plan)
}
func checkCodexPlanValues(config map[string]any, plan gatewayplan.ConfigPlan) error {
	providers, ok := config["model_providers"].(map[string]any)
	if !ok {
		return ErrCodexEffectiveConfig
	}
	p, ok := providers[LegacyCodexProviderID].(map[string]any)
	if !ok {
		return ErrCodexEffectiveConfig
	}
	if config["model"] != plan.Model || config["model_provider"] != LegacyCodexProviderID || p["base_url"] != plan.BaseURL || p["wire_api"] != "responses" || p["requires_openai_auth"] != false || p["env_key"] != LegacyCodexScopedEnvKey {
		return ErrCodexEffectiveConfig
	}
	return nil
}
func applyCodexNativeConfiguration(ctx context.Context, req CodexNativeConfigRequest, open codexNativeOpen) (NativeConfigWrite, error) {
	return applyCodexNativeAndComplete(ctx, req, open, nil)
}

type codexNativeCompletion func(*codexLockedFiles, gatewayplan.ConfigPlan) error

func applyCodexNativeAndComplete(ctx context.Context, req CodexNativeConfigRequest, open codexNativeOpen, complete codexNativeCompletion) (result NativeConfigWrite, err error) {
	if req.Codec == nil || open == nil {
		return result, ErrCodexNativeBinding
	}
	// Before creating locks/directories, validate actual ownership and plan.
	state, err := req.Codec.InspectFiles(req.Context)
	if err != nil {
		return result, err
	}
	plan, err := codexPlan(req, state)
	if err != nil {
		return result, err
	}
	files, err := lockCodexFiles(req.Context)
	if err != nil {
		return result, err
	}
	defer files.close()
	state, err = req.Codec.InspectFiles(req.Context)
	if err != nil {
		return result, err
	}
	plan, err = codexPlan(req, state)
	if err != nil {
		return result, err
	}
	initial, _, err := files.read(CodexConfigPath)
	if err != nil {
		return result, err
	}
	before, err := decodeCodexTOML(initial)
	if err != nil {
		return result, err
	}
	plan = codexPlanDefaults(plan, before)
	expectedConfig, err := plannedCodexMap(before, plan)
	if err != nil {
		return result, err
	}
	result.Status = "native_configuration_pending"
	finish := func() { result.ChangedPaths = append([]string(nil), files.changed...) }
	defer finish()
	client, err := open(ctx)
	if err != nil {
		return result, err
	}
	defer func() {
		if client != nil {
			client.Close()
		}
	}()
	snapshot, err := client.ReadConfig(ctx)
	if err != nil {
		return result, err
	}
	if err = checkCodexNativeRead(snapshot, nil); err != nil {
		return result, err
	}
	if _, ok := snapshot.Version(); !ok {
		if state.ConfigurationOwner != "absent" {
			return result, codexnative.ErrVersion
		}
		// Fresh only. The retained fresh ownership observation is not converted to
		// a platform verdict. Bootstrap gives the native server a real user layer.
		raw, e := toml.Marshal(expectedConfig)
		if e != nil {
			return result, ErrCodexTOML
		}
		round, e := decodeCodexTOML(raw)
		if e != nil || !reflect.DeepEqual(codexOther(expectedConfig), codexOther(round)) {
			return result, ErrCodexPreservation
		}
		if err = files.write(CodexConfigPath, raw); err != nil {
			return result, err
		}
		if closeErr := client.Close(); closeErr != nil {
			result.OutcomeUnknown = true
			result.Status = "native_configuration_close_unknown"
			client = nil
			return result, closeErr
		}
		client = nil
		client, err = open(ctx)
		if err != nil {
			return result, err
		}
		snapshot, err = client.ReadConfig(ctx)
		if err != nil {
			return result, err
		}
		if err = checkCodexNativeRead(snapshot, nil); err != nil {
			return result, err
		}
		if _, ok := snapshot.Version(); !ok {
			return result, codexnative.ErrVersion
		}
	} else {
		// Existing managed state is checked again immediately before native write.
		if _, err = req.Codec.InspectFiles(req.Context); err != nil {
			return result, err
		}
	}
	fresh, _, err := files.read(CodexConfigPath)
	if err != nil {
		return result, err
	}
	expected := initial
	if v, ok := files.last[CodexConfigPath]; ok {
		expected = v
	}
	if !bytes.Equal(fresh, expected) {
		return result, ErrSettingsConflict
	}
	edits := make([]codexnative.Edit, 0, len(plan.Edits))
	for _, v := range plan.Edits {
		edits = append(edits, codexnative.Edit{KeyPath: v.KeyPath, ValueJSON: json.RawMessage(v.ValueJSON)})
	}
	_, err = client.BatchWrite(ctx, snapshot, edits)
	if err != nil {
		result.OutcomeUnknown = errors.Is(err, codexnative.ErrOutcomeUnknown)
		if result.OutcomeUnknown {
			result.Status = "native_configuration_outcome_unknown"
		}
		return result, err
	}
	if closeErr := client.Close(); closeErr != nil {
		result.OutcomeUnknown = true
		result.Status = "native_configuration_close_unknown"
		client = nil
		return result, closeErr
	}
	client = nil
	written, _, err := files.read(CodexConfigPath)
	if err != nil {
		return result, err
	}
	current, err := decodeCodexTOML(written)
	if err != nil {
		return result, err
	}
	if !bytes.Equal(written, initial) {
		files.noteChanged(CodexConfigPath)
	}
	if !reflect.DeepEqual(codexOther(expectedConfig), codexOther(current)) {
		return result, ErrCodexPreservation
	}
	if err = checkCodexPlanValues(current, plan); err != nil {
		return result, err
	}
	// Re-open the actual checked process: reloadUserConfig=false does not make
	// the original process a valid fresh effective-config proof.
	client, err = open(ctx)
	if err != nil {
		return result, err
	}
	snapshot, err = client.ReadConfig(ctx)
	if err != nil {
		return result, err
	}
	if err = checkCodexNativeRead(snapshot, &plan); err != nil {
		return result, err
	}
	final, _, err := files.read(CodexConfigPath)
	if err != nil {
		return result, err
	}
	if !bytes.Equal(final, written) {
		return result, ErrSettingsConflict
	}
	// Close the final plain readback process before any scoped completion/seal.
	if closeErr := client.Close(); closeErr != nil {
		result.OutcomeUnknown = true
		result.Status = "native_configuration_close_unknown"
		client = nil
		return result, closeErr
	}
	client = nil
	files.last[CodexConfigPath] = append([]byte(nil), written...)
	result.Status = "native_configuration_only"
	if complete != nil {
		if err = complete(files, plan); err != nil {
			if errors.Is(err, codexnative.ErrTransport) {
				result.OutcomeUnknown = true
			}
			return result, err
		}
		result.Status = "configured_only"
	}
	return result, nil
}
