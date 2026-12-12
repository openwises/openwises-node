package codexownership_test

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"openwises/platform/internal/codexownership"
	"openwises/platform/internal/gatewayplan"
)

const fixtureSHA = "8cb27a69cde05bf18c51a076213a33e5b05a5e2bfbac567799224249c1fa75ed"

var declared = map[string]error{
	"selected_provider_int_valid_marker":  codexownership.ErrMalformedConfig,  // D1
	"selected_provider_list_valid_marker": codexownership.ErrMalformedConfig,  // D1
	"result_list":                         codexownership.ErrMalformedAccount, // D2
	"result_null":                         codexownership.ErrMalformedAccount, // D2
	"result_string":                       codexownership.ErrMalformedAccount, // D2
}

var codes = map[string]error{
	"personal_auth_requires_review":        codexownership.ErrPersonalAuthRequiresReview,
	"managed_configuration_changed":        codexownership.ErrManagedConfigurationChanged,
	"custom_configuration_requires_review": codexownership.ErrCustomConfigurationRequiresReview,
	"native_authentication_conflict":       codexownership.ErrNativeAuthenticationConflict,
}

type result struct {
	OK       bool                       `json:"ok"`
	Code     string                     `json:"code"`
	Raised   string                     `json:"raised"`
	Existing map[string]json.RawMessage `json:"existing"`
}

func matches(t *testing.T, id string, r result, err error) bool {
	t.Helper()
	if r.OK {
		return err == nil
	}
	want, ok := codes[r.Code]
	return ok && errors.Is(err, want)
}

func strPtrJSON(p *string) string {
	b, _ := json.Marshal(p)
	return string(b)
}

func TestMatchesSourceOracle(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "fixtures", "q41ownershipaccount", "source.json"))
	if err != nil {
		t.Fatal(err)
	}
	if h := sha256.Sum256(raw); hex.EncodeToString(h[:]) != fixtureSHA {
		t.Fatal("source fixture changed")
	}
	var d struct {
		Ownership []struct {
			ID              string          `json:"id"`
			Config          json.RawMessage `json:"config"`
			AuthPresent     bool            `json:"auth_present"`
			MarkerPresent   bool            `json:"marker_present"`
			ProviderPresent bool            `json:"provider_present"`
			LauncherPresent bool            `json:"launcher_present"`
			MarkerValid     bool            `json:"marker_valid"`
			Result          result          `json:"result"`
		} `json:"ownership"`
		Account []struct {
			ID       string          `json:"id"`
			Response json.RawMessage `json:"response"`
			Result   result          `json:"result"`
		} `json:"account"`
	}
	if err := json.Unmarshal(raw, &d); err != nil {
		t.Fatal(err)
	}
	if len(d.Ownership) != 26 || len(d.Account) != 18 {
		t.Fatalf("cases %d/%d", len(d.Ownership), len(d.Account))
	}
	identical, decl := 0, 0
	for _, c := range d.Ownership {
		v := codexownership.MarkerVerdict{}
		if c.MarkerValid {
			v = codexownership.VerifiedMarkerForTest() // test-only synthetic authority
		}
		ex, err := codexownership.Existing(codexownership.Facts{Config: c.Config, AuthFilePresent: c.AuthPresent,
			MarkerPresent: c.MarkerPresent, ProviderFilePresent: c.ProviderPresent, LauncherFilePresent: c.LauncherPresent}, v)
		if want, ok := declared[c.ID]; ok {
			if !c.Result.OK || !errors.Is(err, want) {
				t.Errorf("%s: declared %v, got %v (source %+v)", c.ID, want, err, c.Result)
			}
			decl++
			continue
		}
		if !matches(t, c.ID, c.Result, err) {
			t.Errorf("%s: go %v, source %+v", c.ID, err, c.Result)
			continue
		}
		if c.Result.OK {
			e := c.Result.Existing
			got := map[string]string{"configuration_owner": `"` + ex.ConfigurationOwner + `"`, "auth_owner": `"` + ex.AuthOwner + `"`,
				"selected_provider": strPtrJSON(ex.SelectedProvider), "credential_store": strPtrJSON(ex.CredentialStore),
				"auth_type": strPtrJSON(ex.AuthType), "has_custom_provider": "false", "managed_configuration_modified": "false"}
			if ex.HasCustomProvider || ex.ManagedConfigurationModified {
				t.Errorf("%s: flags set", c.ID)
			}
			bad := false
			for k, want := range got {
				var a, b any
				_ = json.Unmarshal(e[k], &a)
				_ = json.Unmarshal([]byte(want), &b)
				if !reflect.DeepEqual(a, b) {
					t.Errorf("%s: %s go %s source %s", c.ID, k, want, e[k])
					bad = true
				}
			}
			if len(e) != len(got) || bad {
				t.Errorf("%s: field set differs", c.ID)
				continue
			}
		}
		identical++
	}
	for _, c := range d.Account {
		err := codexownership.CheckAccountRead(c.Response)
		if want, ok := declared[c.ID]; ok {
			if c.Result.Raised != "AttributeError" || !errors.Is(err, want) {
				t.Errorf("%s: declared %v, got %v (source %+v)", c.ID, want, err, c.Result)
			}
			decl++
			continue
		}
		if !matches(t, c.ID, c.Result, err) {
			t.Errorf("%s: go %v, source %+v", c.ID, err, c.Result)
			continue
		}
		identical++
	}
	t.Logf("identical=%d declared=%d", identical, decl)
	if identical != 39 || decl != 5 {
		t.Fatalf("identical=%d declared=%d", identical, decl)
	}
}

// Production code can never reach platform ownership: the zero verdict is
// unverified, MarkerVerdict has no exported fields, and no exported function
// returns a verdict.
func TestNoProductionProducerOfPlatformOwnership(t *testing.T) {
	typ := reflect.TypeOf(codexownership.MarkerVerdict{})
	for i := 0; i < typ.NumField(); i++ {
		if typ.Field(i).IsExported() {
			t.Fatalf("exported verdict field %s", typ.Field(i).Name)
		}
	}
	facts := []codexownership.Facts{
		{Config: []byte(`{"model_provider":"openwises"}`), MarkerPresent: true, ProviderFilePresent: true, LauncherFilePresent: true},
		{Config: []byte(`{}`), MarkerPresent: true},
		{Config: []byte(`{"configuration_owner":"platform","auth_owner":"platform"}`)},
	}
	for i, f := range facts {
		ex, err := codexownership.Existing(f, codexownership.MarkerVerdict{})
		if ex.ConfigurationOwner == "platform" || ex.AuthOwner == "platform" {
			t.Errorf("fact %d: forged platform ownership (%v)", i, err)
		}
	}
	if s := codexownership.VerifiedMarkerForTest().String(); s != "MarkerVerdict(opaque)" {
		t.Fatalf("verdict formatting %q", s)
	}
}

// Absent / ambiguous / forged ownership and malformed config fields, fed on
// into the accepted gatewayplan: only absent ownership plans without a marker.
func TestOwnershipIntoGatewayPlan(t *testing.T) {
	req := gatewayplan.Request{GatewayPublicURL: "https://gateway.example/v1", Model: "gpt-5.1-codex",
		PermittedModels: []string{"gpt-5.1-codex"}, ProviderSupportsResponses: true}
	ex, err := codexownership.Existing(codexownership.Facts{Config: []byte(`{"approval_policy":"never"}`)}, codexownership.MarkerVerdict{})
	if err != nil || ex.ConfigurationOwner != "absent" {
		t.Fatalf("absent: %+v %v", ex, err)
	}
	req.Existing = &ex
	if _, err := gatewayplan.Plan(req); err != nil {
		t.Fatalf("absent plan: %v", err)
	}
	for name, f := range map[string]codexownership.Facts{
		"ambiguous surface":       {Config: []byte(`{"model":"m"}`)},
		"ambiguous provider file": {Config: []byte(`{}`), ProviderFilePresent: true},
		"forged marker":           {Config: []byte(`{}`), MarkerPresent: true},
		"personal auth file":      {Config: []byte(`{}`), AuthFilePresent: true},
	} {
		if ex, err := codexownership.Existing(f, codexownership.MarkerVerdict{}); err == nil || ex != (gatewayplan.ExistingState{}) {
			t.Errorf("%s: %+v %v", name, ex, err)
		}
	}
	for name, cfg := range map[string]string{
		"not object":         `["model"]`,
		"null":               `null`,
		"invalid UTF-8":      "{\"model\":\"\xff\"}",
		"lone surrogate":     `{"x":"\ud800"}`,
		"trailing":           `{}]`,
		"NaN":                `{"x":NaN}`,
		"store not string":   `{"cli_auth_credentials_store":true}`,
		"provider is object": `{"model_provider":{"x":1}}`,
	} {
		f := codexownership.Facts{Config: []byte(cfg), MarkerPresent: true}
		_, err := codexownership.Existing(f, codexownership.VerifiedMarkerForTest())
		if err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestAccountReadWrongStates(t *testing.T) {
	if err := codexownership.CheckAccountRead([]byte(`{"account":null,"requiresOpenaiAuth":false}`)); err != nil {
		t.Fatal(err)
	}
	for _, r := range []string{
		`{"account":{"type":"apiKey"},"requiresOpenaiAuth":false}`, `{"account":{"type":"chatgpt"},"requiresOpenaiAuth":true}`,
		`{"account":null,"requiresOpenaiAuth":true}`, `{"account":null}`, `{"account":null,"requiresOpenaiAuth":0}`,
		`{"account":null,"RequiresOpenaiAuth":false}`, `{"account":"","requiresOpenaiAuth":false}`,
	} {
		if err := codexownership.CheckAccountRead([]byte(r)); !errors.Is(err, codexownership.ErrNativeAuthenticationConflict) {
			t.Errorf("%s: %v", r, err)
		}
	}
	for _, r := range []string{`[]`, `null`, `"x"`, `{"account":NaN}`, "{\"x\":\"\xff\"}", `{"x":"\udc00"}`, `{}{}`, ``} {
		if err := codexownership.CheckAccountRead([]byte(r)); !errors.Is(err, codexownership.ErrMalformedAccount) {
			t.Errorf("%q: %v", r, err)
		}
	}
}

// Q41 S5/S6.R1 regression (Root HOLD 12:39): the auth.json gate (:274)
// precedes reading and parsing the config (:275), so an auth file refuses
// with personal_auth_requires_review whatever the config text is.
func TestR1AuthFileGatePrecedesConfigDecode(t *testing.T) {
	for name, cfg := range map[string]string{
		"null":          `null`,
		"not object":    `["model"]`,
		"invalid UTF-8": "{\"model\":\"\xff\"}",
		"trailing":      `{}]`,
		"NaN":           `{"x":NaN}`,
		"empty":         ``,
	} {
		f := codexownership.Facts{Config: []byte(cfg), AuthFilePresent: true, MarkerPresent: true}
		if _, err := codexownership.Existing(f, codexownership.VerifiedMarkerForTest()); !errors.Is(err, codexownership.ErrPersonalAuthRequiresReview) {
			t.Errorf("%s: %v, want personal_auth_requires_review", name, err)
		}
	}
	// without the auth file the same configs are still malformed
	if _, err := codexownership.Existing(codexownership.Facts{Config: []byte(`null`)}, codexownership.MarkerVerdict{}); !errors.Is(err, codexownership.ErrMalformedConfig) {
		t.Errorf("null config without auth file: %v", err)
	}
}
