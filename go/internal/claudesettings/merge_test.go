package claudesettings

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const mergeFixtureSHA = "af87127a25174ed64bc5d0031764fa0dbbe816b5924ad221117a08c38b1cbdac"

type modeResult struct {
	OK              *string `json:"ok"`
	Error           string  `json:"error"`
	InputsUnchanged bool    `json:"inputs_unchanged"`
}

type fixture struct {
	Cases []struct {
		ID        string      `json:"id"`
		Existing  string      `json:"existing"`
		Managed   [][2]string `json:"managed"`
		Native    modeResult  `json:"native"`
		Extension modeResult  `json:"extension"`
	} `json:"cases"`
	Outside []json.RawMessage `json:"outside_typed_domain"`
	Status  []struct {
		Defaults bool   `json:"defaults"`
		C        bool   `json:"configured"`
		CLI      bool   `json:"cli_answered"`
		EC       bool   `json:"extension_config_confirmed"`
		EA       bool   `json:"extension_answered"`
		Status   string `json:"status"`
	} `json:"verification_status"`
}

func load(t *testing.T) fixture {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "fixtures", "claudesettings-merge", "source.json"))
	if err != nil {
		t.Fatal(err)
	}
	if h := sha256.Sum256(raw); hex.EncodeToString(h[:]) != mergeFixtureSHA {
		t.Fatal("source fixture changed")
	}
	var d fixture
	if err := json.Unmarshal(raw, &d); err != nil {
		t.Fatal(err)
	}
	return d
}

func envVars(pairs [][2]string) []EnvVar {
	out := []EnvVar{}
	for _, p := range pairs {
		out = append(out, EnvVar{p[0], p[1]})
	}
	return out
}

func check(t *testing.T, id string, got []byte, err error, want modeResult) bool {
	t.Helper()
	if !want.InputsUnchanged {
		t.Fatalf("%s: source mutated its input", id)
	}
	switch {
	case want.OK != nil:
		if err != nil || string(got) != *want.OK {
			t.Errorf("%s: go %q %v, source %q", id, got, err, *want.OK)
			return false
		}
	default:
		if got != nil || err == nil || err.Error() != want.Error {
			t.Errorf("%s: go %q %v, source error %q", id, got, err, want.Error)
			return false
		}
	}
	return true
}

func TestMergeMatchesSourceOracle(t *testing.T) {
	d := load(t)
	if len(d.Cases) != 33 || len(d.Outside) != 8 {
		t.Fatalf("fixture shape %d %d", len(d.Cases), len(d.Outside))
	}
	identical := 0
	for _, c := range d.Cases {
		in := []byte(c.Existing)
		managed := envVars(c.Managed)
		snap := append([]EnvVar(nil), managed...)
		for _, m := range []struct {
			mode Mode
			want modeResult
		}{{ModeNative, c.Native}, {ModeExtension, c.Extension}} {
			got, err := Merge(in, managed, m.mode)
			if check(t, c.ID, got, err, m.want) {
				identical++
			}
		}
		if string(in) != c.Existing || !slices.Equal(snap, managed) {
			t.Fatalf("%s: input mutated", c.ID)
		}
	}
	t.Logf("identical=%d of 66", identical)
	if identical != 66 {
		t.Fatalf("identical=%d", identical)
	}
}

func TestVerificationStatusMatchesSource(t *testing.T) {
	d := load(t)
	if len(d.Status) != 17 {
		t.Fatal("status rows")
	}
	for _, s := range d.Status {
		if got := VerificationStatus(s.C, s.CLI, s.EC, s.EA); got != s.Status {
			t.Errorf("%+v: go %s", s, got)
		}
	}
	for _, c := range [][3]bool{{true, true, false}, {false, true, false}} {
		if s := VerificationStatus(c[0], c[1], c[2], true); strings.HasPrefix(s, "extension") {
			t.Fatal("CLI success established extension acceptance")
		}
	}
}

func TestStrictDeltas(t *testing.T) {
	mg := []EnvVar{{"ANTHROPIC_API_KEY", "PLACEHOLDER"}}
	for _, bad := range []string{
		`{"a":1,"a":2}`, `{"env":{"X":"1","X":"2"}}`, `{"claudeCode.environmentVariables":[{"name":"A","name":"B"}]}`,
		`{"a":[{"b":1,"b":1}]}`, `{} {}`, `{"a":NaN}`, "{\"a\":\"\xff\"}", `{"a":1`, ``, `   `,
	} {
		for _, m := range []Mode{ModeNative, ModeExtension} {
			if got, err := Merge([]byte(bad), mg, m); !errors.Is(err, ErrMalformedSettings) || got != nil {
				t.Errorf("%q mode %d: %q %v", bad, m, got, err)
			}
		}
	}
	for _, bad := range [][]EnvVar{{{"A", "1"}, {"A", "2"}}, {{"A\xff", "1"}}, {{"A", "\xc3"}}} {
		if got, err := Merge([]byte(`{}`), bad, ModeNative); !errors.Is(err, ErrManagedEnv) || got != nil {
			t.Errorf("%q: %v", bad, err)
		}
	}
	for _, top := range []string{`[]`, `null`, `"x"`, `5`, `true`} {
		if _, err := Merge([]byte(top), mg, ModeExtension); !errors.Is(err, ErrNotObjects) {
			t.Errorf("%s: %v", top, err)
		}
	}
	if _, err := Merge([]byte(`{}`), mg, 0); err == nil {
		t.Fatal("invalid mode accepted")
	}
	// preserved values keep their own (semantically equal) escape spelling
	got, err := Merge([]byte("{\"x\":\"\\u00e9\",\"n\":1e2}"), nil, ModeNative)
	if err != nil || string(got) != "{\"x\":\"\\u00e9\",\"n\":1e2,\"env\":{}}" {
		t.Fatalf("%s %v", got, err)
	}
}

// From the source tests: idempotence and no leakage between managed sets.
func TestIdempotentAndNoLeak(t *testing.T) {
	original := []byte(`{"permissions":{"deny":["Read(.env)"]},"env":{"KEEP":"secret-free"},"claudeCode.environmentVariables":[{"name":"KEEP","value":"secret-free"}]}`)
	a := []EnvVar{{"ANTHROPIC_API_KEY", "MOCK_KEY_A"}, {"ANTHROPIC_BASE_URL", "https://mock.invalid"}}
	b := []EnvVar{{"ANTHROPIC_API_KEY", "MOCK_KEY_B"}}
	for _, m := range []Mode{ModeNative, ModeExtension} {
		first, err := Merge(original, a, m)
		if err != nil {
			t.Fatal(err)
		}
		again, err := Merge(first, a, m)
		if err != nil || !bytes.Equal(again, first) {
			t.Fatalf("mode %d not idempotent: %s", m, again)
		}
		other, _ := Merge(original, b, m)
		if bytes.Contains(other, []byte("MOCK_KEY_A")) || bytes.Contains(first, []byte("MOCK_KEY_B")) || bytes.Contains(original, []byte("MOCK_KEY")) {
			t.Fatal("managed values leaked")
		}
	}
	// the token is removed only when the API key is managed
	got, _ := Merge([]byte(`{"env":{"ANTHROPIC_AUTH_TOKEN":"KEEP"}}`), nil, ModeNative)
	if !bytes.Contains(got, []byte(`"ANTHROPIC_AUTH_TOKEN":"KEEP"`)) {
		t.Fatal("token removed without a managed API key")
	}
}

// Q41.e.R1 regression (Root HOLD 10:38): unrelated valid numbers outside
// float64 range are preserved (syntax walk uses UseNumber), and escaped lone
// UTF-16 surrogates anywhere in the existing settings are refused (declared
// strict delta D3a) instead of silently becoming U+FFFD.
func TestR1LargeNumbersAndLoneSurrogateEscapes(t *testing.T) {
	mg := []EnvVar{{"ANTHROPIC_BASE_URL", "https://gateway.example/v1"}}
	for _, m := range []Mode{ModeNative, ModeExtension} {
		for _, body := range []string{`{"x":1e309}`, `{"x":[1e309,-1E400,123456789012345678901234567890]}`, `{"env":{"N":1e309},"y":{"z":2e308}}`} {
			got, err := Merge([]byte(body), mg, m)
			if err != nil || !bytes.Contains(got, []byte("e309")) && !bytes.Contains(got, []byte("2e308")) {
				t.Errorf("mode %d %s: %s %v", m, body, got, err)
			}
		}
		for _, body := range []string{`{"\ud800":1}`, `{"x":"\udc00"}`, `{"env":{"\udbff":"v"}}`, `{"x":["a\ud800b"]}`,
			`{"claudeCode.environmentVariables":[{"name":"\ud800","value":""}]}`, `{"x":"\ud800\u0041"}`, `{"x":"\udc00\ud800"}`} {
			if got, err := Merge([]byte(body), mg, m); !errors.Is(err, ErrMalformedSettings) || got != nil {
				t.Errorf("mode %d %s: %s %v, want ErrMalformedSettings", m, body, got, err)
			}
		}
		got, err := Merge([]byte(`{"\ud83d\ude00":"\ud83d\ude00","k":"\\ud800"}`), mg, m)
		if err != nil || !bytes.Contains(got, []byte("\U0001F600")) || !bytes.Contains(got, []byte(`\\ud800`)) {
			t.Errorf("mode %d: paired escapes / escaped backslash: %s %v", m, got, err)
		}
	}
}
