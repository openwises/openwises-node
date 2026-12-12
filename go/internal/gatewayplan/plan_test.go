package gatewayplan

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"openwises/platform/internal/gatewaybaseurl"
	"openwises/platform/internal/legacybrand"
)

const planFixtureSHA = "93a70a953643635239e3399854811b6a4310a87acf796af017a46fd3d3216d68"

type fixtureExisting struct {
	ConfigurationOwner           *string `json:"configuration_owner"`
	AuthOwner                    *string `json:"auth_owner"`
	SelectedProvider             *string `json:"selected_provider"`
	AuthType                     *string `json:"auth_type"`
	CredentialStore              *string `json:"credential_store"`
	HasCustomProvider            bool    `json:"has_custom_provider"`
	ManagedConfigurationModified bool    `json:"managed_configuration_modified"`
}

type fixturePlan struct {
	BaseURL                   string     `json:"base_url"`
	Model                     string     `json:"model"`
	Edits                     [][]string `json:"edits"`
	ProviderID                string     `json:"provider_id"`
	AuthStrategy              string     `json:"auth_strategy"`
	LoginArguments            []string   `json:"login_arguments"`
	AuthenticationTransport   string     `json:"authentication_transport"`
	ExpectedNativeAccountType *string    `json:"expected_native_account_type"`
	ScopedEnvKey              string     `json:"scoped_env_key"`
	Verification              string     `json:"verification"`
}

type fixture struct {
	Cases []struct {
		ID      string `json:"id"`
		Request struct {
			Existing  *fixtureExisting `json:"existing"`
			URL       string           `json:"gateway_public_url"`
			Model     string           `json:"model"`
			Permitted []string         `json:"permitted_models"`
			Responses bool             `json:"provider_supports_responses"`
			Test      bool             `json:"test_context"`
		} `json:"request"`
		Result struct {
			OK    bool         `json:"ok"`
			Plan  *fixturePlan `json:"plan"`
			Error string       `json:"error"`
		} `json:"result"`
	} `json:"cases"`
	Untyped []json.RawMessage `json:"untyped"`
	RPC     []struct {
		Version *string         `json:"expected_version"`
		Params  json.RawMessage `json:"params"`
		Error   string          `json:"error"`
	} `json:"rpc"`
	RPCUntyped []json.RawMessage `json:"rpc_untyped"`
}

func load(t *testing.T) fixture {
	t.Helper()
	raw, err := legacybrand.ReadFixture(filepath.Join("..", "..", "fixtures", "gatewayplan", "source.json"))
	if err != nil {
		t.Fatal(err)
	}
	if h := sha256.Sum256(raw); hex.EncodeToString(h[:]) != planFixtureSHA {
		t.Fatal("source fixture changed")
	}
	var f fixture
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	return f
}

func view(p ConfigPlan) fixturePlan {
	edits := make([][]string, len(p.Edits))
	for i, e := range p.Edits {
		edits[i] = []string{e.KeyPath, e.ValueJSON}
	}
	return fixturePlan{p.BaseURL, p.Model, edits, p.ProviderID, p.AuthStrategy, p.LoginArguments,
		p.AuthenticationTransport, p.ExpectedNativeAccountType, p.ScopedEnvKey, p.Verification}
}

func deref(p *string) string {
	if p == nil {
		return "" // Python None owner: not absent/platform, same refusal as ""
	}
	return *p
}

func TestPlanMatchesSourceOracle(t *testing.T) {
	f := load(t)
	if len(f.Cases) != 59 || len(f.Untyped) != 11 {
		t.Fatalf("fixture shape %d/%d", len(f.Cases), len(f.Untyped))
	}
	identical, failed := 0, 0
	for _, c := range f.Cases {
		r := Request{GatewayPublicURL: c.Request.URL, Model: c.Request.Model, PermittedModels: c.Request.Permitted,
			ProviderSupportsResponses: c.Request.Responses, TestContext: c.Request.Test}
		if e := c.Request.Existing; e != nil {
			r.Existing = &ExistingState{ConfigurationOwner: deref(e.ConfigurationOwner), AuthOwner: deref(e.AuthOwner),
				SelectedProvider: e.SelectedProvider, AuthType: e.AuthType, CredentialStore: e.CredentialStore,
				HasCustomProvider: e.HasCustomProvider, ManagedConfigurationModified: e.ManagedConfigurationModified}
		}
		snapshot := append([]string(nil), r.PermittedModels...)
		p, err := Plan(r)
		if !slices.Equal(snapshot, r.PermittedModels) {
			t.Fatalf("%s: permitted models mutated", c.ID)
		}
		switch {
		case c.Result.OK && err == nil && reflect.DeepEqual(view(p), *c.Result.Plan):
			identical++
		case !c.Result.OK && err != nil && err.Error() == c.Result.Error:
			identical++
		default:
			failed++
			t.Errorf("%s: go %+v %v, source %+v", c.ID, view(p), err, c.Result)
		}
	}
	t.Logf("cases identical=%d failed=%d", identical, failed)
	if identical != 59 {
		t.Fatalf("identical=%d", identical)
	}
}

func TestRPCWriteParamsMatchSource(t *testing.T) {
	f := load(t)
	if len(f.RPC) != 11 || len(f.RPCUntyped) != 2 {
		t.Fatal("rpc fixture shape")
	}
	base, err := Plan(Request{GatewayPublicURL: "https://gateway.example/v1", Model: "gpt-5.1-codex",
		PermittedModels: []string{"gpt-5.1-codex"}, Existing: &ExistingState{ConfigurationOwner: "absent", AuthOwner: "absent"},
		ProviderSupportsResponses: true})
	if err != nil {
		t.Fatal(err)
	}
	identical := 0
	for i, c := range f.RPC {
		got, err := base.RPCWriteParams(c.Version)
		if c.Error != "" {
			if err == nil || err.Error() != c.Error {
				t.Errorf("rpc %d: %v, want %s", i, err, c.Error)
				continue
			}
			identical++
			continue
		}
		b, _ := json.Marshal(got)
		var g, w any
		_ = json.Unmarshal(b, &g)
		_ = json.Unmarshal(c.Params, &w)
		if err != nil || !reflect.DeepEqual(g, w) {
			t.Errorf("rpc %d: %s %v, want %s", i, b, err, c.Params)
			continue
		}
		identical++
	}
	if identical != 11 {
		t.Fatalf("rpc identical=%d", identical)
	}
	// U1: invalid UTF-8 is refused (Python str cannot hold it).
	for _, v := range []string{"v\xff", "\xed\xa0\x80"} {
		if _, err := base.RPCWriteParams(&v); !errors.Is(err, ErrInvalidVersion) {
			t.Errorf("%q accepted", v)
		}
	}
}

func TestReuseAndNoAliasing(t *testing.T) {
	good := &ExistingState{ConfigurationOwner: "absent", AuthOwner: "absent"}
	for url, want := range map[string]error{
		"http://gateway.example/v1": gatewaybaseurl.ErrHTTPSRequired,
		"https://10.0.0.1/v1":       gatewaybaseurl.ErrNonpublic,
		"https://localhost/v1":      gatewaybaseurl.ErrLoopbackTestOnly,
		"https://bücher.example":    nil, // Q41.i D1 inherited: refused, any gatewaybaseurl error
	} {
		_, err := Plan(Request{GatewayPublicURL: url, Model: "m", PermittedModels: []string{"m"}, Existing: good, ProviderSupportsResponses: true})
		if want != nil && !errors.Is(err, want) || want == nil && err == nil {
			t.Errorf("%s: %v", url, err)
		}
	}
	p, err := Plan(Request{GatewayPublicURL: "https://gateway.example", Model: "m", PermittedModels: []string{"m"}, Existing: good, ProviderSupportsResponses: true})
	if err != nil {
		t.Fatal(err)
	}
	v := "ver"
	w, _ := p.RPCWriteParams(&v)
	v = "changed"
	if *w.ExpectedVersion != "ver" {
		t.Fatal("expectedVersion aliased")
	}
	w.Edits[0].KeyPath = "x"
	if p.Edits[0].KeyPath != "model" {
		t.Fatal("plan edits aliased by params")
	}
	if strings.Contains(p.Edits[2].ValueJSON, "\": ") || strings.Contains(p.Edits[2].ValueJSON, ", \"") {
		t.Fatal("provider JSON not compact")
	}
	if _, err := Plan(Request{Model: "m\xff", PermittedModels: []string{"m\xff"}, Existing: good, ProviderSupportsResponses: true}); !errors.Is(err, ErrModelRequired) {
		t.Fatal("invalid UTF-8 model accepted")
	}
}
