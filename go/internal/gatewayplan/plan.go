// Package gatewayplan (Q41.j) is the pure 83c codex_config.plan_gateway:
// ownership/capability/model refusal and the exact Codex config edit plan.
// It holds no credential, writes nothing and is not authorization, Responses
// capability or entitlement proof; a plan is data for a checked writer.
package gatewayplan

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"unicode/utf8"

	"openwises/platform/internal/gatewaybaseurl"
)

// Source CodexConfigError messages; URL errors come from gatewaybaseurl.
var (
	ErrExistingRequired       = errors.New("Verified existing-state metadata is required")
	ErrReviewRequired         = errors.New("Existing user configuration or authentication requires review")
	ErrResponsesUnestablished = errors.New("Responses API compatibility has not been established")
	ErrModelRequired          = errors.New("A permitted Codex model is required")
	ErrInvalidVersion         = errors.New("Invalid native configuration version")
)

const (
	ProviderID   = "openwises"
	ScopedEnvKey = "OPENWISES_CODEX_GATEWAY_API_KEY"
)

// ExistingState is caller-verified metadata (nil pointer = Python None).
type ExistingState struct {
	ConfigurationOwner, AuthOwner               string
	SelectedProvider, AuthType, CredentialStore *string
	HasCustomProvider                           bool
	ManagedConfigurationModified                bool
}

// Request is the plan_gateway keyword arguments.
type Request struct {
	GatewayPublicURL          string
	Model                     string
	PermittedModels           []string
	Existing                  *ExistingState
	ProviderSupportsResponses bool
	TestContext               bool
	// WorkspaceGatewayURL, when set, is the server-owned in-machine address
	// of the moderation proxy (gatewaybaseurl.NormalizeWorkspace) that the
	// workspace's Codex uses instead of the public gateway URL.
	WorkspaceGatewayURL string
}

// ConfigEdit is one native config edit; ValueJSON is the exact source text.
type ConfigEdit struct{ KeyPath, ValueJSON string }

// ConfigPlan mirrors the source CodexConfigPlan.
type ConfigPlan struct {
	BaseURL, Model            string
	Edits                     []ConfigEdit
	ProviderID                string
	AuthStrategy              string
	LoginArguments            []string
	AuthenticationTransport   string
	ExpectedNativeAccountType *string
	ScopedEnvKey              string
	Verification              string
}

func in(p *string, allowNil bool, vals ...string) bool {
	if p == nil {
		return allowNil
	}
	for _, v := range vals {
		if *p == v {
			return true
		}
	}
	return false
}

func validModel(m string) bool {
	if len(m) < 1 || len(m) > 128 {
		return false
	}
	for i := 0; i < len(m); i++ {
		c := m[i]
		alnum := c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9'
		if i == 0 && !alnum {
			return false
		}
		if !alnum && c != '.' && c != '_' && c != ':' && c != '/' && c != '+' && c != '-' {
			return false
		}
	}
	return true
}

// pyString is json.dumps(s, ensure_ascii=False) for a valid UTF-8 string.
func pyString(s string) string {
	var b bytes.Buffer
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		default:
			if r < 0x20 {
				fmt.Fprintf(&b, `\u%04x`, r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
	return b.String()
}

// Plan is plan_gateway in source check order.
func Plan(r Request) (ConfigPlan, error) {
	e := r.Existing
	if e == nil {
		return ConfigPlan{}, ErrExistingRequired
	}
	owner := func(s string) bool { return s == "absent" || s == "platform" }
	if !owner(e.ConfigurationOwner) || !owner(e.AuthOwner) ||
		!in(e.AuthType, true, "apiKey") || !in(e.CredentialStore, true, "file") ||
		e.HasCustomProvider || e.ManagedConfigurationModified ||
		!in(e.SelectedProvider, true, "openai", ProviderID) {
		return ConfigPlan{}, ErrReviewRequired
	}
	if !r.ProviderSupportsResponses {
		return ConfigPlan{}, ErrResponsesUnestablished
	}
	if !validModel(r.Model) {
		return ConfigPlan{}, ErrModelRequired
	}
	permitted := false
	for _, m := range r.PermittedModels {
		if m == r.Model {
			permitted = true
			break
		}
	}
	if !permitted {
		return ConfigPlan{}, ErrModelRequired
	}
	var base string
	var err error
	if r.WorkspaceGatewayURL != "" {
		base, err = gatewaybaseurl.NormalizeWorkspace(r.WorkspaceGatewayURL)
	} else {
		base, err = gatewaybaseurl.Normalize(r.GatewayPublicURL, r.TestContext)
	}
	if err != nil {
		return ConfigPlan{}, err
	}
	provider := `{"name":` + pyString("OpenWises gateway") + `,"base_url":` + pyString(base) +
		`,"wire_api":"responses","requires_openai_auth":false,"env_key":` + pyString(ScopedEnvKey) +
		`,"supports_websockets":false}`
	return ConfigPlan{
		BaseURL: base,
		Model:   r.Model,
		Edits: []ConfigEdit{
			{"model", pyString(r.Model)},
			{"model_provider", pyString(ProviderID)},
			{"model_providers." + ProviderID, provider},
		},
		ProviderID:              ProviderID,
		AuthStrategy:            "scoped_env",
		LoginArguments:          []string{},
		AuthenticationTransport: "private_file_to_scoped_child_env",
		ScopedEnvKey:            ScopedEnvKey,
		Verification:            "planned_only",
	}, nil
}

// RPCEdit is one native config/batchWrite edit.
type RPCEdit struct {
	KeyPath       string          `json:"keyPath"`
	Value         json.RawMessage `json:"value"`
	MergeStrategy string          `json:"mergeStrategy"`
}

// WriteParams is the source rpc_write_params result.
type WriteParams struct {
	Edits            []RPCEdit `json:"edits"`
	ReloadUserConfig bool      `json:"reloadUserConfig"`
	ExpectedVersion  *string   `json:"expectedVersion,omitempty"`
}

// RPCWriteParams is CodexConfigPlan.rpc_write_params. Invalid UTF-8 is
// refused (U1). The caller still needs a checked writer and conflict policy.
func (p ConfigPlan) RPCWriteParams(expectedVersion *string) (WriteParams, error) {
	if v := expectedVersion; v != nil {
		if *v == "" || !utf8.ValidString(*v) || utf8.RuneCountInString(*v) > 512 {
			return WriteParams{}, ErrInvalidVersion
		}
		for _, r := range *v {
			if r < 0x20 {
				return WriteParams{}, ErrInvalidVersion
			}
		}
	}
	out := WriteParams{Edits: make([]RPCEdit, 0, len(p.Edits))}
	for _, e := range p.Edits {
		out.Edits = append(out.Edits, RPCEdit{KeyPath: e.KeyPath, Value: json.RawMessage(e.ValueJSON), MergeStrategy: "replace"})
	}
	if expectedVersion != nil {
		v := *expectedVersion
		out.ExpectedVersion = &v
	}
	return out, nil
}
