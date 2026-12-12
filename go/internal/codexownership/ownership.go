// Package codexownership (Q41 proof S5/S6) ports only the pure decisions of
// 83c codex_runtime.Session that the source explicitly evidences: the
// ExistingCodexState ownership decision (start :274-277, :292 and
// existing_state :295-307) and the native account/read check (apply
// :354-356).
//
// Platform ownership is proven in the source only by the service-sealed
// marker: _seal/_unseal (:378-385) use crypto.encrypt/decrypt, AES-GCM under
// the service master key, and the service compares the unsealed binding with
// the current binding (:440-444). Go has no master key and no unseal, so this
// package has NO producer of a verified MarkerVerdict: its zero value is
// unverified, and production code can never reach configuration_owner
// "platform". Nothing here reads files, calls native RPC or handles
// credentials; a result is a decision over caller-supplied facts only.
package codexownership

import (
	"bytes"
	"encoding/json"
	"errors"
	"unicode/utf8"

	"openwises/platform/internal/gatewayplan"
)

// Source RuntimeErrorCode values.
var (
	ErrPersonalAuthRequiresReview        = errors.New("personal_auth_requires_review")
	ErrManagedConfigurationChanged       = errors.New("managed_configuration_changed")
	ErrCustomConfigurationRequiresReview = errors.New("custom_configuration_requires_review")
	ErrNativeAuthenticationConflict      = errors.New("native_authentication_conflict")
)

// Declared strict deltas.
var (
	// ErrMalformedConfig (D1): config facts outside the typed domain: not one
	// strict JSON object, or a non-string model_provider (the source passes
	// it on as an arbitrary value).
	ErrMalformedConfig = errors.New("codexownership: config facts are malformed")
	// ErrMalformedAccount (D2): an account/read result that is not one strict
	// JSON object (the source raises AttributeError).
	ErrMalformedAccount = errors.New("codexownership: native account/read result is malformed")
)

// MarkerVerdict is the service-side marker verification result. Its zero
// value is "unverified". There is deliberately no exported way to construct a
// verified verdict: only the service unseal (absent in Go) can prove it.
type MarkerVerdict struct{ verified bool }

func (MarkerVerdict) String() string     { return "MarkerVerdict(opaque)" }
func (v MarkerVerdict) GoString() string { return v.String() }

// Facts are the caller-observed probe facts of one Session.start.
type Facts struct {
	// Config is the parsed ~/.codex/config.toml as one JSON object.
	Config              []byte
	AuthFilePresent     bool // .codex/auth.json exists
	MarkerPresent       bool // .codex/openwises/managed.json exists (non-empty)
	ProviderFilePresent bool // .codex/openwises/provider.json exists
	LauncherFilePresent bool // .codex/openwises/launcher.py exists
}

var managedSurface = []string{"model", "model_provider", "model_providers", "profile", "profiles"}

// Existing is the source ownership decision in source order: the start gates,
// then existing_state's marker and surface checks, then the state fields.
func Existing(f Facts, v MarkerVerdict) (gatewayplan.ExistingState, error) {
	// R1: the auth.json gate (:274) runs before the config is read and parsed
	// (:275), so it refuses first whatever the config text is.
	if f.AuthFilePresent {
		return gatewayplan.ExistingState{}, ErrPersonalAuthRequiresReview
	}
	config, ok := strictObject(f.Config)
	if !ok {
		return gatewayplan.ExistingState{}, ErrMalformedConfig
	}
	store, ok := optString(config, "cli_auth_credentials_store")
	if !ok || store != nil && *store != "file" { // :276-277
		return gatewayplan.ExistingState{}, ErrPersonalAuthRequiresReview
	}
	surface := false // :292 key presence
	for _, k := range managedSurface {
		if _, ok := config[k]; ok {
			surface = true
		}
	}
	if f.MarkerPresent && !v.verified { // :297
		return gatewayplan.ExistingState{}, ErrManagedConfigurationChanged
	}
	if !f.MarkerPresent && (surface || f.ProviderFilePresent || f.LauncherFilePresent) { // :298-299
		return gatewayplan.ExistingState{}, ErrCustomConfigurationRequiresReview
	}
	selected, ok := optString(config, "model_provider")
	if !ok {
		return gatewayplan.ExistingState{}, ErrMalformedConfig // D1
	}
	owner := "absent"
	if f.MarkerPresent {
		owner = "platform" // reachable only with a verified verdict
	}
	return gatewayplan.ExistingState{ConfigurationOwner: owner, AuthOwner: owner, SelectedProvider: selected,
		CredentialStore: store}, nil // auth_type None, has_custom_provider/managed_configuration_modified False (:304-307)
}

// CheckAccountRead is apply's account/read decision (:354-356): accepted only
// when "account" is absent or null and "requiresOpenaiAuth" is exactly false.
// Acceptance is not a claim of paid access or identity.
func CheckAccountRead(raw []byte) error {
	o, ok := strictObject(raw)
	if !ok {
		return ErrMalformedAccount // D2
	}
	if a, ok := o["account"]; ok && !isNull(a) {
		return ErrNativeAuthenticationConflict
	}
	if r, ok := o["requiresOpenaiAuth"]; !ok || !bytes.Equal(bytes.TrimSpace(r), []byte("false")) {
		return ErrNativeAuthenticationConflict
	}
	return nil
}

func isNull(r json.RawMessage) bool { return bytes.Equal(bytes.TrimSpace(r), []byte("null")) }

// strictObject: valid UTF-8, one valid JSON value without escaped lone
// surrogates, and that value is an object (exact-case keys via map decode).
func strictObject(raw []byte) (map[string]json.RawMessage, bool) {
	if !utf8.Valid(raw) || !json.Valid(raw) || hasLoneSurrogateEscape(raw) {
		return nil, false
	}
	t := bytes.TrimSpace(raw)
	if len(t) == 0 || t[0] != '{' {
		return nil, false
	}
	var o map[string]json.RawMessage
	if json.Unmarshal(t, &o) != nil {
		return nil, false
	}
	return o, true
}

// optString is config.get(key) for a value that must be a string or absent/null.
func optString(o map[string]json.RawMessage, key string) (*string, bool) {
	r, ok := o[key]
	if !ok || isNull(r) {
		return nil, true
	}
	var s string
	if bytes.TrimSpace(r)[0] != '"' || json.Unmarshal(r, &s) != nil {
		return nil, false
	}
	return &s, true
}

func hexRune(b []byte) (rune, bool) {
	if len(b) < 4 {
		return 0, false
	}
	var r rune
	for _, c := range b[:4] {
		switch {
		case c >= '0' && c <= '9':
			r = r<<4 | rune(c-'0')
		case c >= 'a' && c <= 'f':
			r = r<<4 | rune(c-'a'+10)
		case c >= 'A' && c <= 'F':
			r = r<<4 | rune(c-'A'+10)
		default:
			return 0, false
		}
	}
	return r, true
}

func hasLoneSurrogateEscape(tok []byte) bool {
	for i := 0; i < len(tok); i++ {
		if tok[i] != '\\' || i+1 >= len(tok) {
			continue
		}
		if tok[i+1] != 'u' {
			i++
			continue
		}
		r, ok := hexRune(tok[i+2:])
		if ok && r >= 0xD800 && r <= 0xDFFF {
			if r <= 0xDBFF && i+7 < len(tok) && tok[i+6] == '\\' && tok[i+7] == 'u' {
				if r2, ok2 := hexRune(tok[i+8:]); ok2 && r2 >= 0xDC00 && r2 <= 0xDFFF {
					i += 11
					continue
				}
			}
			return true
		}
		i += 5
	}
	return false
}
