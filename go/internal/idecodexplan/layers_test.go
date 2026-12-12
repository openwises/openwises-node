package idecodexplan

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const layersFixtureSHA = "a20e5711a8d246a655a415e8708cc44e6f9c24afda5eabdd0a842b7af68380ed"

type oracleResult struct {
	OK             bool   `json:"ok"`
	Code           string `json:"code"`
	Raised         string `json:"raised"`
	InputUnchanged bool   `json:"input_unchanged"`
}

type oracleCase struct {
	ID       string          `json:"id"`
	Response json.RawMessage `json:"response"`
	Before   oracleResult    `json:"before"`
	After    oracleResult    `json:"after"`
}

// Synthetic provider from the original test (data, not authority).
var synthetic = ProviderOverlay{Name: "OpenWises gateway", BaseURL: "https://gateway.example/v1", WireAPI: "responses",
	RequiresOpenAIAuth: false, EnvKey: "OPENWISES_CODEX_GATEWAY_API_KEY", SupportsWebsockets: false}

// declared typed strict deltas: case id -> expected Go outcome per mode
var deltas = map[string][2]string{
	"disabled_reason_true_bool": {"malformed", "malformed"},
	"disabled_reason_zero":      {"malformed", "malformed"},
	"session_bool_as_int_zero":  {"conflict", "conflict"}, // before identical; after differs (Python 0==False)
	"name_not_object":           {"malformed", "malformed"},
	"layer_not_object":          {"malformed", "malformed"},
	"layers_object_not_list":    {"malformed", "malformed"},
	"response_layers_string":    {"malformed", "malformed"},
}

func outcome(err error) string {
	switch {
	case err == nil:
		return "ok"
	case errors.Is(err, ErrConfigurationConflict):
		return "conflict"
	case errors.Is(err, ErrMalformedLayers):
		return "malformed"
	}
	return "other:" + err.Error()
}

func sourceOutcome(r oracleResult) string {
	switch {
	case r.OK:
		return "ok"
	case r.Code == "effective_configuration_conflict":
		return "conflict"
	case r.Raised != "":
		return "raised:" + r.Raised
	}
	return "unknown"
}

func TestLayersMatchSourceOracle(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "fixtures", "idecodexplan-layers", "source.json"))
	if err != nil {
		t.Fatal(err)
	}
	if h := sha256.Sum256(raw); hex.EncodeToString(h[:]) != layersFixtureSHA {
		t.Fatal("source fixture changed")
	}
	var d struct {
		Overlay struct {
			ModelProviders struct {
				OpenWises map[string]any `json:"openwises"`
			} `json:"model_providers"`
		} `json:"expected_overlay_synthetic"`
		Cases []oracleCase `json:"cases"`
	}
	if err := json.Unmarshal(raw, &d); err != nil {
		t.Fatal(err)
	}
	if got, _ := json.Marshal(synthetic.object()); !bytes.Equal(got, mustJSON(t, d.Overlay.ModelProviders.OpenWises)) {
		t.Fatalf("synthetic provider differs from the oracle overlay: %s", got)
	}
	if len(d.Cases) != 41 {
		t.Fatalf("cases %d", len(d.Cases))
	}
	identical, declared := 0, 0
	for _, c := range d.Cases {
		in := append([]byte(nil), c.Response...)
		var before, after string
		cr, err := DecodeConfigRead(in)
		if err != nil {
			before, after = outcome(err), outcome(err)
		} else {
			before, after = outcome(CheckLayersBefore(cr)), outcome(CheckLayersAfter(cr, synthetic))
		}
		if !bytes.Equal(in, c.Response) || !c.Before.InputUnchanged || !c.After.InputUnchanged {
			t.Fatalf("%s: input mutated", c.ID)
		}
		if want, ok := deltas[c.ID]; ok {
			if before != want[0] || after != want[1] {
				t.Errorf("%s: declared delta want %v, got %s/%s (source %s/%s)", c.ID, want, before, after, sourceOutcome(c.Before), sourceOutcome(c.After))
			}
			declared++
			continue
		}
		if before != sourceOutcome(c.Before) || after != sourceOutcome(c.After) {
			t.Errorf("%s: go %s/%s, source %s/%s", c.ID, before, after, sourceOutcome(c.Before), sourceOutcome(c.After))
			continue
		}
		identical++
	}
	t.Logf("identical=%d declared=%d", identical, declared)
	if identical != 34 || declared != 7 {
		t.Fatalf("identical=%d declared=%d", identical, declared)
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestLayersBoundsAndNoAuthorityInputs(t *testing.T) {
	big := []byte(`{"layers":[` + strings.Repeat(`{"name":{"type":"user"}},`, maxLayers) + `{"name":{"type":"user"}}]}`)
	if _, err := DecodeConfigRead(big); !errors.Is(err, ErrMalformedLayers) {
		t.Fatal("more than maxLayers accepted")
	}
	if _, err := DecodeConfigRead(bytes.Repeat([]byte(" "), maxConfigReadBytes+1)); !errors.Is(err, ErrMalformedLayers) {
		t.Fatal("oversized input accepted")
	}
	for _, bad := range []string{`[]`, `null`, `"x"`, `{"layers":false}`, `{"layers":[{"name":{"type":5},"config":{}}]}`, `{"layers":[{"name":null}]}`} {
		if _, err := DecodeConfigRead([]byte(bad)); !errors.Is(err, ErrMalformedLayers) {
			t.Errorf("%s accepted", bad)
		}
	}
	// a different provider value never matches the fixed overlay
	exact := `{"layers":[{"name":{"type":"sessionFlags"},"config":{"model_provider":"openwises"}}]}`
	cr, _ := DecodeConfigRead([]byte(exact))
	other := synthetic
	other.BaseURL = "https://elsewhere.example/v1"
	if err := CheckLayersAfter(cr, other); err != nil {
		t.Fatal("provider-name-only subset should not depend on the provider value")
	}
	full := `{"layers":[{"name":{"type":"sessionFlags"},"config":{"model_providers":{"openwises":` + string(mustJSON(t, synthetic.object())) + `}}}]}`
	cr, _ = DecodeConfigRead([]byte(full))
	if err := CheckLayersAfter(cr, other); !errors.Is(err, ErrConfigurationConflict) {
		t.Fatal("overlay with a different expected provider accepted")
	}
	if err := CheckLayersAfter(cr, synthetic); err != nil {
		t.Fatalf("exact overlay refused: %v", err)
	}
	if s := cr.String(); strings.Contains(s, "gateway") {
		t.Fatal("ConfigRead formatting leaks content")
	}
}

// Root 09:49: an explicit overlay no-mutation assertion, separate from the
// source response snapshots.
func TestOverlayNotMutatedByChecks(t *testing.T) {
	p := synthetic
	before := mustJSON(t, p.object())
	for _, raw := range []string{
		`{"layers":[{"name":{"type":"sessionFlags"},"config":{"model_providers":{"openwises":{"name":"changed"}}}}]}`,
		`{"layers":[{"name":{"type":"sessionFlags"},"config":{"model_provider":"openwises","model_providers":{"openwises":` + string(before) + `}}}]}`,
	} {
		cr, err := DecodeConfigRead([]byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		_ = CheckLayersAfter(cr, p)
		_ = CheckLayersBefore(cr)
	}
	if p != synthetic || !bytes.Equal(mustJSON(t, p.object()), before) {
		t.Fatal("expected overlay mutated by a check")
	}
}

// Q41.d.R1 regression (Root 09:53): raw invalid UTF-8 is refused before JSON
// decoding; valid non-ASCII text is unaffected.
func TestR1RawInvalidUTF8Refused(t *testing.T) {
	bad := []byte("{\"layers\":[{\"name\":{\"type\":\"project\"},\"disabledReason\":\"x\xff\",\"config\":{\"model\":null}}]}")
	if _, err := DecodeConfigRead(bad); !errors.Is(err, ErrMalformedLayers) {
		t.Fatalf("raw 0xFF accepted: %v", err)
	}
	for _, b := range [][]byte{[]byte("{\"layers\":[]}\xc3"), []byte("\xed\xa0\x80")} {
		if _, err := DecodeConfigRead(b); !errors.Is(err, ErrMalformedLayers) {
			t.Fatalf("invalid UTF-8 %q accepted", b)
		}
	}
	good := []byte("{\"layers\":[{\"name\":{\"type\":\"project\"},\"disabledReason\":\"d\u00e9sactiv\u00e9\",\"config\":{\"model\":null}}]}")
	cr, err := DecodeConfigRead(good)
	if err != nil || CheckLayersBefore(cr) != nil {
		t.Fatalf("valid non-ASCII disabledReason: %v", err)
	}
	raw := []byte("{\"layers\":[{\"name\":{\"type\":\"project\"},\"disabledReason\":\"\u00e9\",\"config\":{\"model\":null}}]}")
	if _, err := DecodeConfigRead(raw); err != nil {
		t.Fatalf("valid raw UTF-8 refused: %v", err)
	}
}
