package instanceweb

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"sync"
	"testing"

	"openwises/platform/internal/legacybrand"
)

// Golden replay of the portal IDE, key and SSH area: testdata/golden_ide.json
// from go/fixtures/generate_instanceweb_ide_golden.py. The Python logic ran
// for real with only the host side stubbed; here the same host side is a
// fake (IdeHost, IdeCodexRuntime, App.Gateway, usrHostOps.ProvisionUser)
// that follows the scenario's "ide" script and records its calls, which
// must equal the Python side calls in order.

type ideScript struct {
	Fail  map[string]json.RawMessage `json:"fail"`
	Fails map[string]int             `json:"fails"`
	Usage map[string][]struct {
		TokensUsed int64    `json:"tokens_used"`
		TokensCap  *int64   `json:"tokens_cap"`
		CostUsed   float64  `json:"cost_used"`
		CostCap    *float64 `json:"cost_cap"`
		Spent      bool     `json:"spent"`
		Window     string   `json:"window"`
		Period     string   `json:"period"`
	} `json:"usage"`
	GatewayCode    json.RawMessage `json:"gateway_code"`
	GatewayNotDict bool            `json:"gateway_notdict"`
}

type ideFake struct {
	usrUnwiredHost
	mu    sync.Mutex
	s     ideScript
	calls []map[string]any
}

func (f *ideFake) rec(call string, args ...any) {
	if args == nil {
		args = []any{}
	}
	f.calls = append(f.calls, map[string]any{"call": call, "args": args})
}

// fail returns the scripted failure: ("", false) none, (msg, true) a
// message (or "" for a bare true).
func (f *ideFake) fail(name string) (string, bool) {
	raw, ok := f.s.Fail[name]
	if !ok || string(raw) == "null" || string(raw) == "false" {
		return "", false
	}
	var msg string
	json.Unmarshal(raw, &msg)
	return msg, true
}

func (f *ideFake) WriteCodeServerConfig(_ context.Context, sysuser string, port int64, password string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rec("ide.write_config", sysuser, port, password)
	if msg, ok := f.fail("write_config"); ok {
		return IdeErr(msg)
	}
	return nil
}

func (f *ideFake) RestartIDE(_ context.Context, sysuser string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rec("ide.systemctl", "restart", sysuser)
	if msg, ok := f.fail("restart"); ok {
		return IdeErr(msg)
	}
	return nil
}

func (f *ideFake) ApplyClaudeConfig(_ context.Context, uid int64, username string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rec("ide.claude_layout", "u_"+username)
	if _, ok := f.fail("claude"); ok {
		return IdeErr("Claude runtime layout could not be safely resolved")
	}
	if msg, ok := f.fail("claude_write"); ok {
		return IdeErr(msg)
	}
	return nil
}

func (f *ideFake) ScheduleExtensionInstall(_ context.Context, uid int64, username string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rec("ide_extensions.schedule_install", uid, username)
	if _, ok := f.fail("schedule"); ok {
		return errors.New("Could not schedule IDE extension installation")
	}
	return nil
}

func (f *ideFake) InstallPubkey(_ context.Context, username, pubkey string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rec("provision.install_pubkey", username, pubkey)
	if msg, ok := f.fail("install_pubkey"); ok {
		return IdeProvisionError(msg)
	}
	if msg, ok := f.fail("install_pubkey_other"); ok {
		return errors.New(msg)
	}
	return nil
}

func (f *ideFake) ProvisionUser(_ context.Context, username, pubkey, secret string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rec("provision.provision_user", username, pubkey, secret)
	if msg, ok := f.fail("provision_user"); ok {
		return IdeProvisionError(msg)
	}
	return nil
}

func (f *ideFake) Usage(_ context.Context, keyID string) ([]UsageRow, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rec("gateway.usage", keyID, true)
	if _, ok := f.fail("usage"); ok {
		return nil, ErrGatewayUnavailable
	}
	var out []UsageRow
	for _, u := range f.s.Usage[keyID] {
		r := UsageRow{Window: u.Window, Period: u.Period, TokensUsed: u.TokensUsed, CostUsed: u.CostUsed, Spent: u.Spent}
		if u.TokensCap != nil {
			r.TokensCap = *u.TokensCap
		}
		if u.CostCap != nil {
			r.CostCap = *u.CostCap
		}
		out = append(out, r)
	}
	return out, nil
}

func (f *ideFake) PrepareGateway(_ context.Context, q IdeCodexGatewayRequest) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	models := []any{}
	for _, m := range q.PermittedModels {
		models = append(models, m)
	}
	f.rec("codex_runtime.prepare_gateway", q.SysUser, q.GatewayPublicURL, q.Model, models, q.OwnKey, q.OwnerID,
		q.PortalOrigin, q.ProviderSupportsResponses)
	if _, ok := f.fail("prepare_gateway"); ok {
		return "", errors.New("runtime down")
	}
	if f.s.GatewayNotDict {
		return "", errors.New("not a dict")
	}
	if f.s.GatewayCode == nil {
		return "configured", nil
	}
	var code string
	json.Unmarshal(f.s.GatewayCode, &code) // null -> ""
	return code, nil
}

func (f *ideFake) PublishSnapshot(_ context.Context, uid int64, username string, st IdeCodexState) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	var exp any
	if st.ExpiresAt != nil {
		exp = *st.ExpiresAt
	}
	f.rec("ide_codex.publish_snapshot", uid, username, st.Code, exp)
	if _, ok := f.fail("publish"); ok {
		return errors.New("publish down")
	}
	return nil
}

func TestIdeGoldenScenarios(t *testing.T) {
	g := loadGoldenFile(t, "golden_ide.json")
	raw, err := legacybrand.ReadFixture(filepath.Join("testdata", "golden_ide.json"))
	if err != nil {
		t.Fatal(err)
	}
	var extra struct {
		BaseURL   map[string]*string `json:"ide_gateway_base_url"`
		Scenarios []struct {
			Name string    `json:"name"`
			Ide  ideScript `json:"ide"`
		} `json:"scenarios"`
	}
	if err := json.Unmarshal(raw, &extra); err != nil {
		t.Fatal(err)
	}
	scripts := map[string]ideScript{}
	for _, s := range extra.Scenarios {
		scripts[s.Name] = s.Ide
	}
	fakes := map[*App]*ideFake{}
	goldenAfter[g] = func(t *testing.T, a *App, sc *goldenScenario) {
		f := fakes[a]
		got, _ := json.Marshal(f.calls)
		want, _ := json.Marshal(sc.SideCalls)
		if len(f.calls) == 0 && len(sc.SideCalls) == 0 {
			return
		}
		if !jsonEquivalent(got, want) {
			t.Errorf("side calls\n got %s\nwant %s", got, want)
		}
	}
	t.Cleanup(func() { delete(goldenAfter, g) })
	dropSupersededScenarios(t, g, goldenSuperseded["golden_ide.json"])
	replayGolden(t, g, func(t *testing.T, a *App, sc *goldenScenario) {
		f := &ideFake{s: scripts[sc.Name]}
		fakes[a] = f
		t.Cleanup(func() { IdeForget(a); UsrForget(a) })
		IdeSetHost(a, f)
		IdeSetCodexRuntime(a, f)
		UsrSetHostOps(a, f)
		a.Gateway = f
		IdeSetGatewayBaseURL(a, func(u string) (string, error) {
			if v := extra.BaseURL[u]; v != nil {
				return *v, nil
			}
			return "", errors.New("Invalid server gateway URL")
		})
		for ip, n := range f.s.Fails {
			for i := 0; i < n; i++ {
				a.recordFail(ip)
			}
		}
	})
}
