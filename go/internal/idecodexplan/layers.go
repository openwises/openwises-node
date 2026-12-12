// Package idecodexplan (Q41.d) holds pure decisions over native Codex
// configuration data. It reads no files, launches nothing and holds no
// authority: the expected overlay is synthetic plan DATA, not a verified
// session, and a passing check is not effective-config/owner verification.
package idecodexplan

import (
	"bytes"
	"encoding/json"
	"errors"
	"reflect"
	"unicode/utf8"
)

var (
	// ErrConfigurationConflict is the source RuntimeErrorCode
	// 'effective_configuration_conflict'.
	ErrConfigurationConflict = errors.New("effective_configuration_conflict")
	// ErrMalformedLayers rejects envelopes outside the typed supported domain.
	ErrMalformedLayers = errors.New("native configuration layers are malformed")
)

const (
	maxConfigReadBytes = 1 << 20
	maxLayers          = 512
)

var managedKeys = []string{"model", "model_provider", "model_providers", "profile", "profiles"}

// ProviderOverlay is the fixed OpenWises provider entry of the expected plan.
type ProviderOverlay struct {
	Name, BaseURL, WireAPI, EnvKey         string
	RequiresOpenAIAuth, SupportsWebsockets bool
}

func (p ProviderOverlay) object() map[string]any {
	return map[string]any{"name": p.Name, "base_url": p.BaseURL, "wire_api": p.WireAPI,
		"requires_openai_auth": p.RequiresOpenAIAuth, "env_key": p.EnvKey, "supports_websockets": p.SupportsWebsockets}
}

type layer struct {
	typ      *string
	disabled bool
	config   map[string]json.RawMessage // nil when absent or not a JSON object
}

// ConfigRead is a copied, typed view of a native config/read response.
type ConfigRead struct{ layers []layer }

func (ConfigRead) String() string     { return "NativeConfigRead(redacted)" }
func (c ConfigRead) GoString() string { return c.String() }

func isNull(r json.RawMessage) bool {
	return len(r) == 0 || bytes.Equal(bytes.TrimSpace(r), []byte("null"))
}

// DecodeConfigRead decodes the bounded typed envelope (see the contract).
func DecodeConfigRead(raw []byte) (ConfigRead, error) {
	if len(raw) > maxConfigReadBytes {
		return ConfigRead{}, ErrMalformedLayers
	}
	// Q41.d.R1: the source transport decodes the line strictly (json.loads on
	// bytes raises UnicodeDecodeError); encoding/json would substitute U+FFFD.
	if !utf8.Valid(raw) {
		return ConfigRead{}, ErrMalformedLayers
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil || top == nil {
		return ConfigRead{}, ErrMalformedLayers
	}
	var out ConfigRead
	rawLayers, ok := top["layers"]
	if !ok || isNull(rawLayers) {
		return out, nil
	}
	var items []json.RawMessage
	if err := json.Unmarshal(rawLayers, &items); err != nil || len(items) > maxLayers {
		return ConfigRead{}, ErrMalformedLayers
	}
	for _, it := range items {
		var obj map[string]json.RawMessage
		if err := json.Unmarshal(it, &obj); err != nil || obj == nil {
			return ConfigRead{}, ErrMalformedLayers
		}
		var l layer
		if n, ok := obj["name"]; ok && !isNull(n) {
			var name map[string]json.RawMessage
			if err := json.Unmarshal(n, &name); err != nil || name == nil {
				return ConfigRead{}, ErrMalformedLayers
			}
			if t, ok := name["type"]; ok && !isNull(t) {
				var s string
				if err := json.Unmarshal(t, &s); err != nil {
					return ConfigRead{}, ErrMalformedLayers
				}
				l.typ = &s
			}
		} else if ok && isNull(n) {
			return ConfigRead{}, ErrMalformedLayers // source: None.get raises
		}
		if d, ok := obj["disabledReason"]; ok && !isNull(d) {
			var s string
			if err := json.Unmarshal(d, &s); err != nil {
				return ConfigRead{}, ErrMalformedLayers // declared typed delta
			}
			l.disabled = s != ""
		}
		if c, ok := obj["config"]; ok && !isNull(c) {
			var m map[string]json.RawMessage
			if json.Unmarshal(c, &m) == nil && m != nil {
				l.config = m // non-object configs are ignored, as in the source
			}
		}
		out.layers = append(out.layers, l)
	}
	return out, nil
}

func decodeValue(r json.RawMessage) (any, bool) {
	d := json.NewDecoder(bytes.NewReader(r))
	d.UseNumber()
	var v any
	if err := d.Decode(&v); err != nil {
		return nil, false
	}
	return v, true
}

// CheckLayersBefore is _check_layers(response) with no session allowance.
func CheckLayersBefore(r ConfigRead) error { return check(r, nil) }

// CheckLayersAfter is _check_layers(read, allowed_session=<fixed overlay>).
func CheckLayersAfter(r ConfigRead, p ProviderOverlay) error {
	return check(r, map[string]any{"model_provider": "openwises", "model_providers": map[string]any{"openwises": p.object()}})
}

func check(r ConfigRead, allowed map[string]any) error {
	for _, l := range r.layers {
		if l.disabled || l.config == nil {
			continue
		}
		typ := ""
		if l.typ != nil {
			typ = *l.typ
		}
		if typ == "sessionFlags" && l.typ != nil && allowed != nil {
			touched, allOK := 0, true
			for _, k := range managedKeys {
				raw, ok := l.config[k]
				if !ok {
					continue
				}
				touched++
				want, inAllowed := allowed[k]
				got, okv := decodeValue(raw)
				if !inAllowed || !okv || !reflect.DeepEqual(got, want) {
					allOK = false
				}
			}
			if touched > 0 && allOK {
				continue
			}
		}
		if l.typ != nil && (typ == "user" || typ == "packagedDefaults") {
			continue
		}
		for _, k := range managedKeys {
			if _, ok := l.config[k]; ok {
				return ErrConfigurationConflict
			}
		}
	}
	return nil
}
