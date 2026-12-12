package instanceweb

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"openwises/platform/internal/legacybrand"
)

// Golden replay of the users-and-lifecycle area: testdata/golden_usr.json
// from go/fixtures/generate_instanceweb_usr_golden.py. Every external seam
// (gateway CLI, provision / IDE host operations, mail, hook command, the
// Stripe API) is a fake that follows the scenario's "usr" script and
// records its calls; the recorded calls must equal the Python side calls
// in order. kv_after compares decrypted kv values (pay_paused_<uid>).

type usrScript struct {
	Fail  map[string]json.RawMessage         `json:"fail"`
	Keys  []struct{ ID, Name, State string } `json:"keys"`
	Usage map[string][]struct {
		TokensUsed int64    `json:"tokens_used"`
		TokensCap  *int64   `json:"tokens_cap"`
		CostUsed   float64  `json:"cost_used"`
		CostCap    *float64 `json:"cost_cap"`
		Window     string   `json:"window"`
		Period     string   `json:"period"`
	} `json:"usage"`
	IDETemp        *string `json:"ide_temp"`
	IDEState       *string `json:"ide_state"`
	IDEExisting    bool    `json:"ide_existing"`
	PayUnconfirmed []int   `json:"pay_unconfirmed"`
	PayError       []int   `json:"pay_error"`
}

type usrExtra struct {
	Name    string             `json:"name"`
	Usr     usrScript          `json:"usr"`
	KVAfter map[string]*string `json:"kv_after"`
}

// usrFake implements every seam and records calls in order.
type usrFake struct {
	mu     sync.Mutex
	s      usrScript
	calls  []map[string]any
	counts map[string]int
}

func (f *usrFake) rec(call string, args ...any) {
	if args == nil {
		args = []any{}
	}
	f.calls = append(f.calls, map[string]any{"call": call, "args": args})
}

func (f *usrFake) hit(fn string) bool {
	f.counts[fn]++
	raw, ok := f.s.Fail[fn]
	if !ok {
		return false
	}
	if string(raw) == "true" {
		return true
	}
	var list []int
	json.Unmarshal(raw, &list)
	for _, n := range list {
		if n == f.counts[fn] {
			return true
		}
	}
	return false
}

func (f *usrFake) gw(fn string) error {
	if f.hit(fn) {
		return usrGatewayErr("gw down: " + fn)
	}
	return nil
}

func (f *usrFake) ListKeys(context.Context) ([]usrKeyRow, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rec("gateway.list_keys")
	if err := f.gw("list_keys"); err != nil {
		return nil, err
	}
	var out []usrKeyRow
	for _, k := range f.s.Keys {
		st := k.State
		if st == "" {
			st = "active"
		}
		out = append(out, usrKeyRow{k.ID, k.Name, st})
	}
	return out, nil
}

func (f *usrFake) FindKey(_ context.Context, name string) (*usrKeyRow, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rec("gateway.find_key", name)
	if err := f.gw("find_key"); err != nil {
		return nil, err
	}
	var found *usrKeyRow
	for _, k := range f.s.Keys {
		if k.Name == name {
			found = &usrKeyRow{k.ID, name, "active"}
		}
	}
	return found, nil
}

func (f *usrFake) NewSecret(context.Context) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rec("gateway.new_secret")
	if err := f.gw("new_secret"); err != nil {
		return "", err
	}
	return fmt.Sprintf("sk-apl-new%d", f.counts["new_secret"]), nil
}

func (f *usrFake) AddKey(_ context.Context, name, secret string) (string, string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var s any
	if secret != "" {
		s = secret
	}
	f.rec("gateway.add_key", name, s)
	if err := f.gw("add_key"); err != nil {
		return "", "", err
	}
	if secret == "" {
		secret = "sk-apl-gen-" + name
	}
	return "kid-" + name, secret, nil
}

func (f *usrFake) RemoveKey(_ context.Context, keyID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rec("gateway.remove_key", keyID)
	return f.gw("remove_key")
}

func (f *usrFake) SetLimits(_ context.Context, keyID string, args [][]string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	list := make([]any, len(args))
	for i, a := range args {
		list[i] = a
	}
	f.rec("gateway.set_limits", keyID, list)
	return f.gw("set_limits")
}

func (f *usrFake) SetModels(_ context.Context, keyID string, patterns []string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rec("gateway.set_models", keyID, append([]string{}, patterns...))
	return f.gw("set_models")
}

func (f *usrFake) Usage(_ context.Context, keyID string) ([]UsageRow, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rec("gateway.usage", keyID)
	if err := f.gw("usage"); err != nil {
		return nil, err
	}
	var out []UsageRow
	for _, u := range f.s.Usage[keyID] {
		r := UsageRow{Window: u.Window, Period: u.Period, TokensUsed: u.TokensUsed, CostUsed: u.CostUsed}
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

func (f *usrFake) KeyUsageAll(context.Context) ([]usrKeyUsage, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rec("gateway.key_usage_all")
	return nil, f.gw("key_usage_all")
}

func (f *usrFake) host(kind, call string, args ...any) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rec(call, args...)
	if f.hit(call) {
		return kindErr(kind, "host down: "+call)
	}
	return nil
}

func (f *usrFake) ProvisionUser(_ context.Context, username, pubkey, secret string) error {
	return f.host("ProvisionError", "provision.provision_user", username, pubkey, secret)
}
func (f *usrFake) WriteGatewayEnv(_ context.Context, username, secret string) error {
	return f.host("ProvisionError", "provision.write_gateway_env", username, secret)
}
func (f *usrFake) LockUser(_ context.Context, username string) error {
	return f.host("ProvisionError", "provision.lock_user", username)
}
func (f *usrFake) UnlockUser(_ context.Context, username, pubkey string) error {
	return f.host("ProvisionError", "provision.unlock_user", username, pubkey)
}
func (f *usrFake) DeleteSystemUser(_ context.Context, username string) error {
	return f.host("ProvisionError", "provision.delete_user", username)
}
func (f *usrFake) ProvisionIDE(_ context.Context, uid int64, username, actor string) (map[string]any, error) {
	args := []any{uid, username}
	if actor != "" {
		args = append(args, actor)
	}
	if err := f.host("IdeError", "ide.provision_ide", args...); err != nil {
		return nil, err
	}
	return map[string]any{"url": "https://ide.example.invalid/" + username, "existing": f.s.IDEExisting}, nil
}
func (f *usrFake) RemoveIDE(_ context.Context, uid int64, username string) error {
	return f.host("IdeError", "ide.remove_ide", uid, username)
}
func (f *usrFake) StopIDE(_ context.Context, username string) error {
	return f.host("IdeError", "ide.stop_ide", username)
}
func (f *usrFake) StartIDE(_ context.Context, username string) error {
	return f.host("IdeError", "ide.start_ide", username)
}
func (f *usrFake) ConfigureGateway(_ context.Context, uid int64, username string) error {
	return f.host("IdeError", "ide.configure_gateway", uid, username)
}
func (f *usrFake) AdminResetIDE(_ context.Context, uid int64, username, actor string) (string, error) {
	return "tmp-ide-pass", f.host("IdeError", "ide.admin_reset", uid, username, actor)
}
func (f *usrFake) RevealTemp(_ context.Context, uid int64) (string, error) {
	if err := f.host("IdeError", "ide.reveal_temp", uid); err != nil {
		return "", err
	}
	if f.s.IDETemp != nil {
		return *f.s.IDETemp, nil
	}
	return "", nil
}
func (f *usrFake) ServiceState(_ context.Context, sysuser string) string {
	f.host("IdeError", "ide.service_state", sysuser)
	if f.s.IDEState != nil {
		return *f.s.IDEState
	}
	return "active"
}
func (f *usrFake) CodexPrepare(_ context.Context, uid int64, username string, automatic bool) error {
	return f.host("IdeError", "ide_codex.prepare", uid, username, automatic)
}

func (f *usrFake) Send(_ context.Context, to, subject, text, _ string) (bool, string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rec("mail.send", to, subject, text)
	if f.hit("mail.send") {
		return false, "smtp down"
	}
	return true, ""
}

func (f *usrFake) runHook(_ context.Context, body string) (bool, string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rec("hook.run", body)
	if f.hit("hook.run") {
		return false, "exit 1: boom"
	}
	return true, "done"
}

func (f *usrFake) RoundTrip(r *http.Request) (*http.Response, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	body := ""
	if r.Body != nil {
		b, _ := io.ReadAll(r.Body)
		body = string(b)
	}
	vals, _ := url.ParseQuery(body)
	form := map[string]any{}
	for k := range vals {
		form[k] = vals.Get(k)
	}
	f.rec("pay", r.Method, r.URL.String(), form)
	f.counts["pay"]++
	n := f.counts["pay"]
	in := func(list []int) bool {
		for _, x := range list {
			if x == n {
				return true
			}
		}
		return false
	}
	status, out := 200, ""
	switch {
	case in(f.s.PayError):
		status, out = 500, `{"error": "boom"}`
	case in(f.s.PayUnconfirmed):
		out = `{"id": "other"}`
	default:
		parts := strings.Split(r.URL.Path, "/")
		raw, _ := json.Marshal(map[string]any{"id": parts[len(parts)-1], "cancel_at_period_end": vals.Get("cancel_at_period_end") == "true"})
		out = string(raw)
	}
	h := http.Header{}
	h.Set("Content-Type", "application/json")
	return &http.Response{StatusCode: status, Body: io.NopCloser(bytes.NewReader([]byte(out))), Header: h, Request: r}, nil
}

func usrFakeHash(pw string) (string, error) {
	sum := sha256.Sum256([]byte(pw))
	return "fakehash$" + hex.EncodeToString(sum[:])[:40], nil
}

// usrGoldenExtra, when set, adds wiring after the fakes (used to replay
// the same goldens through the release writer path).
var usrGoldenExtra func(a *App, f *usrFake)

// usrGoldenDB, when set, normalizes db_after results (release deltas).
var usrGoldenDB func(query, gotJSON string) string

func TestUsrGoldenScenarios(t *testing.T) {
	g := loadGoldenFile(t, "golden_usr.json")
	dropSupersededScenarios(t, g, goldenSuperseded["golden_usr.json"])
	if usrGoldenDB != nil {
		goldenDBNormalize[g] = usrGoldenDB
		defer delete(goldenDBNormalize, g)
	}
	raw, err := legacybrand.ReadFixture(filepath.Join("testdata", "golden_usr.json"))
	if err != nil {
		t.Fatal(err)
	}
	var extra struct {
		Scenarios []usrExtra `json:"scenarios"`
	}
	if err := json.Unmarshal(raw, &extra); err != nil {
		t.Fatal(err)
	}
	scripts := map[string]usrExtra{}
	for _, e := range extra.Scenarios {
		scripts[e.Name] = e
	}
	oldHash := HashPassword
	HashPassword = usrFakeHash
	defer func() { HashPassword = oldHash }()
	fakes := map[*App]*usrFake{}
	var fakesMu sync.Mutex
	goldenAfter[g] = func(t *testing.T, a *App, sc *goldenScenario) {
		fakesMu.Lock()
		f := fakes[a]
		fakesMu.Unlock()
		got, _ := json.Marshal(f.calls)
		want, _ := json.Marshal(sc.SideCalls)
		if len(f.calls) == 0 && len(sc.SideCalls) == 0 {
			got, want = []byte("[]"), []byte("[]")
		}
		if !jsonEquivalent(got, want) {
			t.Errorf("side calls\n got %s\nwant %s", got, want)
		}
		for k, want := range scripts[sc.Name].KVAfter {
			v, ok, err := a.Store.KVGet(context.Background(), k)
			if err != nil {
				t.Fatal(err)
			}
			if want == nil && ok || want != nil && (!ok || v != *want) {
				t.Errorf("kv %s = %q (%v), want %v", k, v, ok, want)
			}
		}
		UsrForget(a)
	}
	defer delete(goldenAfter, g)
	replayGolden(t, g, func(t *testing.T, a *App, sc *goldenScenario) {
		f := &usrFake{s: scripts[sc.Name].Usr, counts: map[string]int{}}
		fakesMu.Lock()
		fakes[a] = f
		fakesMu.Unlock()
		UsrSetGateway(a, f)
		UsrSetHostOps(a, f)
		UsrSetHookRunner(a, f.runHook)
		if usrGoldenExtra != nil {
			usrGoldenExtra(a, f)
		}
		n := 0
		UsrSetTokenHex(a, func(nb int) string {
			n++
			s := fmt.Sprintf("%x", 0xabc000+n)
			return strings.Repeat("0", 2*nb-len(s)) + s
		})
		a.Mail = f
		a.PayTransport = f
		// Python compressed some session payloads that Go's zlib cannot
		// shrink by the required 2 bytes; Go then emits the uncompressed
		// form. Compare those cookies through Go's own encoding of the
		// decoded Python payload (same JSON, timestamp and signature key).
		sec, _ := hex.DecodeString(g.SessionHex)
		signer := NewSigner(sec, "session")
		for i, c := range sc.SetCookies {
			m := sessionValueRE.FindStringSubmatch(c)
			if m == nil {
				continue
			}
			obj, err := signer.Loads(m[1], -1, 0)
			if err != nil {
				t.Fatalf("golden cookie: %v", err)
			}
			mine, err := signer.Dumps(obj, g.T0)
			if err != nil {
				t.Fatal(err)
			}
			sc.SetCookies[i] = "apl_session=" + mine + c[len(m[0]):]
		}
	})
}
