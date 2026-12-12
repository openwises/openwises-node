package instanceweb

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"openwises/platform/internal/gateway"
	"openwises/platform/internal/legacybrand"
	"openwises/platform/internal/upstreamauth"
)

// Golden replay for the gateway admin pages (testdata/golden_gwa.json from
// go/fixtures/generate_instanceweb_gwa_golden.py). Fakes mirror the
// generator's: the gateway CLI under the real gateway.Client (scripted
// executor), gateway functions at their boundary (data from the golden),
// and the real upstreamauth.AuthFlows over a scripted bridge. Every call is
// recorded and compared with the scenario's side_calls.

type gwaPresetSpec struct {
	Fid     string       `json:"fid"`
	Method  string       `json:"method"`
	Owner   string       `json:"owner"`
	At      *float64     `json:"at"`
	Advance [][2]*string `json:"advance"`
	Poll    bool         `json:"poll"`
}

type gwaExtraSpec struct {
	GW      string            `json:"gw"`
	Bridge  string            `json:"bridge"`
	Env     map[string]string `json:"env"`
	Presets []gwaPresetSpec   `json:"presets"`
	Clock   float64           `json:"clock"`
}

type gwaGoldenData struct {
	Extra     map[string]gwaExtraSpec         `json:"gwa_extra"`
	Scan      map[string][][6]json.RawMessage `json:"gwa_scan"`
	Providers map[string][]struct {
		ID     string `json:"id"`
		Name   string `json:"name"`
		Type   string `json:"type"`
		Models string `json:"models"`
	} `json:"gwa_providers"`
	Health        map[string][3]json.RawMessage `json:"gwa_health"`
	Import        map[string][2]string          `json:"gwa_import"`
	Catalog       string                        `json:"gwa_catalog"`
	PresetsText   string                        `json:"gwa_presets_text"`
	ModelsText    map[string]string             `json:"gwa_models_text"`
	TestFail      string                        `json:"gwa_test_fail"`
	Signin        map[string]json.RawMessage    `json:"gwa_signin"`
	SigninDefault json.RawMessage               `json:"gwa_signin_default"`
	Prompt0       json.RawMessage               `json:"gwa_prompt0"`
	Prompt1       json.RawMessage               `json:"gwa_prompt1"`
	Poll          map[string]json.RawMessage    `json:"gwa_poll"`
	PluginSignin  []json.RawMessage             `json:"gwa_plugin_signin"`
}

type gwaRecorder struct {
	mu    sync.Mutex
	on    bool
	calls []any
}

func (r *gwaRecorder) add(v map[string]any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.on {
		r.calls = append(r.calls, v)
	}
}

// ---------- gateway ----------

type gwaFakeExec struct {
	d    *gwaGoldenData
	mode string
	rec  *gwaRecorder
}

func (e gwaFakeExec) Exec(cmd []string, _ *string, _ time.Duration) (gateway.Result, error) {
	args := append([]string{}, cmd[1:]...)
	list := make([]any, len(args))
	for i, x := range args {
		list[i] = x
	}
	e.rec.add(map[string]any{"call": "cli", "args": list})
	if e.mode == "down" {
		return gateway.Result{}, gateway.ErrNotFound
	}
	out, fail := e.output(args)
	if fail != "" {
		return gateway.Result{Code: 1, Stderr: fail}, nil
	}
	return gateway.Result{Stdout: out}, nil
}

// output mirrors the generator's cli_output: (stdout, "") or ("", error).
func (e gwaFakeExec) output(a []string) (string, string) {
	two := func(x, y string) bool { return len(a) >= 3 && a[0] == x && a[1] == y }
	has := func(s string) bool {
		for _, x := range a {
			if x == s {
				return true
			}
		}
		return false
	}
	switch {
	case len(a) == 1 && a[0] == "presets":
		if e.mode == "empty" {
			return "", ""
		}
		return e.d.PresetsText, ""
	case two("provider", "models"):
		if e.mode == "empty" {
			return "", ""
		}
		if t, ok := e.d.ModelsText[a[2]]; ok {
			return t, ""
		}
		return "", "no provider " + a[2]
	case two("provider", "add"):
		if has("badkey") || has("key=badkey") {
			return "", "provider add failed: <bad key> & more"
		}
		return "added " + a[2] + "\n", ""
	case two("provider", "test"):
		switch a[2] {
		case "up1":
			return "OK  up1  120ms\n", ""
		case "up3":
			return "", e.d.TestFail
		}
		return "", "probe failed: 401 <unauthorized> " + a[2]
	case two("provider", "rm"):
		switch a[2] {
		case "up2":
			return "", "Provider not found: up2"
		case "up3":
			return "", "permission denied & locked"
		}
		return "removed " + a[2] + "\n", ""
	}
	return "", "unexpected: " + strings.Join(a, " ")
}

type gwaFakeGateway struct {
	gwaClient
	d    *gwaGoldenData
	mode string
	rec  *gwaRecorder
}

func (g gwaFakeGateway) ScanImportable(_ context.Context, include bool) []gateway.ImportSource {
	g.rec.add(map[string]any{"call": "gateway.scan_importable", "args": []any{include}})
	out := []gateway.ImportSource{}
	for _, row := range g.d.Scan[g.mode] {
		var idx int
		var path string
		var readable, found, ready bool
		var sum *struct {
			Known    bool `json:"account_state_known"`
			Count    int  `json:"account_count"`
			Current  bool `json:"current_account_known"`
			Enabled  int  `json:"enabled_count"`
			Exhausts bool `json:"quota_exhausted"`
		}
		for i, dst := range []any{&idx, &path, &readable, &found, &ready, &sum} {
			if err := json.Unmarshal(row[i], dst); err != nil {
				panic(err)
			}
		}
		src := gateway.ImportSource{ImportableTool: gateway.ImportableTools[idx], Path: path,
			Exists: readable && ready, Found: found, ContextReady: ready}
		if sum != nil {
			src.Summary = &gateway.AccountSummary{AccountStateKnown: sum.Known, AccountCount: sum.Count,
				CurrentAccountKnown: sum.Current, EnabledCount: sum.Enabled, QuotaExhausted: sum.Exhausts}
			src.Imported = sum.Current
			src.CanImport = readable && ready && sum.Known && !sum.Current
		}
		out = append(out, src)
	}
	return out
}

func (g gwaFakeGateway) ImportAccounts(_ context.Context, tool, path string) (string, error) {
	g.rec.add(map[string]any{"call": "gateway.import_accounts", "args": []any{tool, path}})
	kv, ok := g.d.Import[tool]
	if !ok {
		kv = g.d.Import[""]
	}
	switch kv[0] {
	case "gwerr":
		return "", &gateway.Error{Msg: kv[1]}
	case "valerr":
		return "", &gateway.ValueError{Msg: kv[1]}
	}
	return kv[1], nil
}

func (g gwaFakeGateway) ProvidersStatus(context.Context) []gateway.ProviderRow {
	g.rec.add(map[string]any{"call": "gateway.providers_status", "args": []any{}})
	out := []gateway.ProviderRow{}
	for _, p := range g.d.Providers[g.mode] {
		out = append(out, gateway.ProviderRow{ID: p.ID, Name: p.Name, Type: p.Type, Models: p.Models})
	}
	return out
}

func (g gwaFakeGateway) ProviderHealth(_ context.Context, pid string) (bool, *int64, string, error) {
	g.rec.add(map[string]any{"call": "gateway.provider_health", "args": []any{pid}})
	h, ok := g.d.Health[pid]
	if !ok {
		h = g.d.Health["nope"]
	}
	var okv bool
	var ms *int64
	var out string
	for i, dst := range []any{&okv, &ms, &out} {
		if err := json.Unmarshal(h[i], dst); err != nil {
			panic(err)
		}
	}
	return okv, ms, out, nil
}

// ---------- upstream_auth bridge ----------

type gwaFakeBridge struct {
	d                *gwaGoldenData
	rec              *gwaRecorder
	running, startOK bool
}

func (b *gwaFakeBridge) Start() error {
	b.rec.add(map[string]any{"call": "bridge.start"})
	if !b.startOK {
		return &upstreamauth.AuthError{Msg: "认证需要与网关同一用户环境的原生 CLI。"}
	}
	b.running = true
	return nil
}

func (b *gwaFakeBridge) Close() { b.running = false }

func gwaObj(raw json.RawMessage) *upstreamauth.Object {
	v, err := upstreamauth.Loads(string(raw))
	if err != nil {
		panic(err)
	}
	return v.(*upstreamauth.Object)
}

func (b *gwaFakeBridge) Request(method, path string, payload *upstreamauth.Object) (*upstreamauth.Object, error) {
	var p any
	if payload != nil {
		if err := json.Unmarshal([]byte(upstreamauth.Dumps(payload)), &p); err != nil {
			panic(err)
		}
	}
	b.rec.add(map[string]any{"call": "bridge.request", "args": []any{method, path, p}})
	if !b.running {
		return nil, &upstreamauth.AuthError{Msg: "原生认证服务未启动，请先加载认证方式。"}
	}
	return b.response(method, path, payload), nil
}

func (b *gwaFakeBridge) response(method, path string, payload *upstreamauth.Object) *upstreamauth.Object {
	str := func(v any) string { s, _ := v.(string); return s }
	methodIs0 := func() bool { i, ok := payload.Get("Method").(upstreamauth.Int); return ok && i.String() == "0" }
	switch {
	case method == "GET" && path == "/api/providers":
		return gwaObj(json.RawMessage(b.d.Catalog))
	case method == "POST" && path == "/api/signin":
		if raw, ok := b.d.Signin[str(payload.Get("Agent"))]; ok {
			return gwaObj(raw)
		}
		return gwaObj(b.d.SigninDefault)
	case method == "POST" && path == "/api/plugin-signin/prompt":
		if str(payload.Get("Value")) == "bad" {
			return upstreamauth.Obj("error", "invalid")
		}
		_, hasKey := payload.Lookup("Key")
		inputs, _ := payload.Get("Inputs").(*upstreamauth.Dict)
		if hasKey || inputs != nil && inputs.Len() > 0 {
			return upstreamauth.NewObject()
		}
		if methodIs0() {
			return gwaObj(b.d.Prompt0)
		}
		return gwaObj(b.d.Prompt1)
	case method == "POST" && path == "/api/plugin-signin":
		if methodIs0() {
			return gwaObj(b.d.PluginSignin[0])
		}
		return gwaObj(b.d.PluginSignin[1])
	case method == "GET" && strings.HasPrefix(path, "/api/signin/"):
		if raw, ok := b.d.Poll[strings.TrimPrefix(path, "/api/signin/")]; ok {
			return gwaObj(raw)
		}
		return upstreamauth.Obj("state", "waiting")
	}
	return upstreamauth.NewObject()
}

func TestGwaGolden(t *testing.T) {
	g := loadGoldenFile(t, "golden_gwa.json")
	raw, err := legacybrand.ReadFixture(filepath.Join("testdata", "golden_gwa.json"))
	if err != nil {
		t.Fatal(err)
	}
	var d gwaGoldenData
	if err := json.Unmarshal(raw, &d); err != nil {
		t.Fatal(err)
	}
	recs := map[string]*gwaRecorder{}
	var recsMu sync.Mutex
	goldenAfter[g] = func(t *testing.T, a *App, sc *goldenScenario) {
		recsMu.Lock()
		rec := recs[sc.Name]
		recsMu.Unlock()
		gj, _ := json.Marshal(rec.calls)
		wj, _ := json.Marshal(sc.SideCalls)
		if !jsonEquivalent(gj, wj) {
			t.Errorf("side calls\n got %s\nwant %s", gj, wj)
		}
	}
	t.Cleanup(func() { delete(goldenAfter, g) })
	replayGolden(t, g, func(t *testing.T, a *App, sc *goldenScenario) {
		ex, ok := d.Extra[sc.Name]
		if !ok {
			t.Fatalf("no gwa_extra for %s", sc.Name)
		}
		rec := &gwaRecorder{}
		recsMu.Lock()
		recs[sc.Name] = rec
		recsMu.Unlock()
		cli := &gateway.Client{Cmd: []string{"openwises-gateway"}, Timeout: time.Second, Exec: gwaFakeExec{&d, ex.GW, rec}}
		gwaSetGateway(a, gwaFakeGateway{gwaClient{cli}, &d, ex.GW, rec})
		env := ex.Env
		gwaSetGetenv(a, func(k string) string { return env[k] })
		bridge := &gwaFakeBridge{d: &d, rec: rec, running: true, startOK: true}
		flows := upstreamauth.NewAuthFlows(bridge)
		clock := 100.0
		flows.Now = func() float64 { return clock }
		for _, p := range ex.Presets {
			clock = 100.0
			if p.At != nil {
				clock = *p.At
			}
			owner := p.Owner
			if owner == "" {
				owner = "admin:1"
			}
			fixed := p.Fid
			flows.Token = func() string { return fixed }
			fid, err := flows.Prepare(owner, p.Method)
			if err != nil {
				t.Fatalf("preset %s: %v", p.Fid, err)
			}
			for _, step := range p.Advance {
				if _, err := flows.Advance(owner, fid, step[0], step[1]); err != nil {
					t.Fatalf("preset %s advance: %v", p.Fid, err)
				}
			}
			if p.Poll {
				if _, err := flows.Poll(owner, fid); err != nil {
					t.Fatalf("preset %s poll: %v", p.Fid, err)
				}
			}
		}
		clock = ex.Clock
		flows.Token = func() string { return a.Token(24) }
		bridge.running, bridge.startOK = ex.Bridge == "running", ex.Bridge != "nostart"
		gwaSetAuth(a, gwaAuth{start: bridge.Start, close: bridge.Close, flows: flows})
		rec.on = true
		t.Cleanup(func() { GwaForget(a) })
	})
}

// TestGwaUnwired: without GwaWire the pages behave like an unreachable
// gateway and a bridge with no native CLI (no process is started).
func TestGwaUnwired(t *testing.T) {
	g := loadGoldenFile(t, "golden_gwa.json")
	a, _ := goldenApp(t, g, "base")
	t.Cleanup(func() { GwaForget(a) })
	if err := a.gwaAuth().start(); err == nil || err.Error() != "认证需要与网关同一用户环境的原生 CLI。" {
		t.Fatalf("start: %v", err)
	}
	if _, err := a.gwaAuth().flows.Methods(); err == nil || err.Error() != "原生认证服务未启动，请先加载认证方式。" {
		t.Fatalf("methods: %v", err)
	}
	gw := a.gwaGW()
	if _, err := gw.Presets(context.Background()); !gateway.IsGatewayError(err) || err.Error() != "gateway CLI is not wired" {
		t.Fatalf("presets: %v", err)
	}
	if err := gw.AddPreset(context.Background(), "deepseek", "k", "BAD"); err == nil || gwaIsGatewayErr(err) {
		t.Fatalf("validation must run before the CLI: %v", err)
	}
	if ok, out, err := gw.TestUpstream(context.Background(), "x"); ok || err != nil || out != "gateway CLI is not wired" {
		t.Fatalf("test: %v %q %v", ok, out, err)
	}
	if _, _, _, err := gw.ProviderHealth(context.Background(), "x"); !gateway.IsGatewayError(err) {
		t.Fatalf("health: %v", err)
	}
	GwaWire(a, gateway.NewClient([]string{"/nonexistent/openwises-gateway"}, time.Second))
	if _, err := a.gwaGW().Presets(context.Background()); err == nil || err.Error() != "gateway CLI not found: /nonexistent/openwises-gateway" {
		t.Fatalf("wired presets: %v", err)
	}
	GwaClose(a)
}
