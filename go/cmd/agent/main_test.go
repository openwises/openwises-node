package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"openwises/platform/internal/nodeconnectivity"
	"openwises/platform/internal/nodelicensing"
)

const (
	testOrigin = "https://license.example.invalid"
	testSiteID = "6d7b5f68-69d2-4d27-bb39-2d105a2143ca"
)

func testBinding() *licensing.Binding {
	return &licensing.Binding{OwnerID: "00000000000000000000000000000001",
		OrderID: "order-A", LicenseID: "license-A", InstanceID: "instance-A"}
}

func testJWK(t *testing.T) map[string]any {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	b64 := func(n *big.Int) string {
		b := n.Bytes()
		for len(b) < 32 {
			b = append([]byte{0}, b...)
		}
		return base64.RawURLEncoding.EncodeToString(b)
	}
	return map[string]any{"kty": "EC", "crv": "P-256",
		"x": b64(priv.PublicKey.X), "y": b64(priv.PublicKey.Y)}
}

// writeTestConfig writes a pinned config in the Python agent's format.
func writeTestConfig(t *testing.T, dir string, extra map[string]any) string {
	t.Helper()
	doc := map[string]any{
		"origin": testOrigin, "site_id": testSiteID,
		"binding": map[string]any{
			"owner_id": "00000000000000000000000000000001",
			"order_id": "order-A", "license_id": "license-A",
			"instance_id": "instance-A"},
		"receipt_keys":      map[string]any{"kid-1": testJWK(t)},
		"automatic_network": false,
		"interval_seconds":  30,
	}
	for k, v := range extra {
		doc[k] = v
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func makeStateDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

// seedCreds initializes real credentials in the state dir and applies
// the caller's record mutation under the credential lock.
func seedCreds(t *testing.T, stateDir string, mutate func(*connectivity.Record)) *connectivity.AgentCredentials {
	t.Helper()
	creds, err := connectivity.NewAgentCredentials(
		filepath.Join(stateDir, "credentials.json"),
		testOrigin, testSiteID, testBinding(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := creds.Initialize(); err != nil {
		t.Fatal(err)
	}
	if mutate != nil {
		err := creds.Locked(func() error {
			rec, err := creds.Read()
			if err != nil {
				return err
			}
			mutate(rec)
			return creds.Write(rec)
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	return creds
}

func setReady(mutate func(*connectivity.Record)) func(*connectivity.Record) {
	return func(rec *connectivity.Record) {
		rec.Set("phase", "ready")
		rec.Set("access", "wi_at_"+strings.Repeat("a", 40))
		rec.Set("refresh", "wi_rt_"+strings.Repeat("b", 40))
		if mutate != nil {
			mutate(rec)
		}
	}
}

type recordRT struct {
	mu      sync.Mutex
	reqs    []string
	handler func(*http.Request) (*http.Response, error)
}

func (r *recordRT) RoundTrip(req *http.Request) (*http.Response, error) {
	r.mu.Lock()
	r.reqs = append(r.reqs, req.Method+" "+req.URL.Path)
	r.mu.Unlock()
	if r.handler != nil {
		return r.handler(req)
	}
	return jsonResp(404, `{"error":"not_found"}`), nil
}

func (r *recordRT) requests() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string{}, r.reqs...)
}

func jsonResp(status int, body string) *http.Response {
	h := make(http.Header)
	h.Set("Content-Type", "application/json")
	return &http.Response{StatusCode: status, Header: h,
		Body: io.NopCloser(strings.NewReader(body))}
}

func credsHash(t *testing.T, stateDir string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(stateDir, "credentials.json"))
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func dirListing(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	names := []string{}
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

func TestParseArgs(t *testing.T) {
	cases := []struct {
		name    string
		args    []string
		wantErr bool
	}{
		{"command first", []string{"run", "--config", "c", "--state-dir", "s"}, false},
		{"flags first", []string{"--config", "c", "--state-dir", "s", "status"}, false},
		{"equals form", []string{"tick", "--config=c", "--state-dir=s", "--apply"}, false},
		{"missing value", []string{"tick", "--config"}, true},
		{"missing state dir", []string{"tick", "--config", "c"}, true},
		{"unknown command", []string{"dance", "--config", "c", "--state-dir", "s"}, true},
		{"unknown flag", []string{"tick", "--config", "c", "--state-dir", "s", "--fast"}, true},
		{"two commands", []string{"tick", "run", "--config", "c", "--state-dir", "s"}, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := parseArgs(c.args)
			if (err != nil) != c.wantErr {
				t.Fatalf("args %v: err = %v, wantErr %v", c.args, err, c.wantErr)
			}
		})
	}
	if code := runMain([]string{"--help"}, nil, &bytes.Buffer{}, &bytes.Buffer{}, runDeps{}); code != 0 {
		t.Fatalf("--help exit = %d", code)
	}
	if code := runMain(nil, nil, &bytes.Buffer{}, &bytes.Buffer{}, runDeps{}); code != 2 {
		t.Fatalf("no args exit = %d, want 2", code)
	}
}

func TestPlanModeIsSideEffectFree(t *testing.T) {
	dir := t.TempDir()
	config := writeTestConfig(t, dir, nil)
	state := makeStateDir(t)
	rt := &recordRT{}
	var out, errBuf bytes.Buffer
	code := runMain([]string{"tick", "--config", config, "--state-dir", state},
		nil, &out, &errBuf, runDeps{roundTripper: rt})
	if code != 0 {
		t.Fatalf("exit = %d", code)
	}
	if got := out.String(); got != "{\"state\":\"plan\",\"command\":\"tick\",\"services_started\":false}\n" {
		t.Fatalf("plan line = %q", got)
	}
	if len(rt.requests()) != 0 || len(dirListing(t, state)) != 0 {
		t.Fatalf("plan mode touched state or network: reqs=%v files=%v",
			rt.requests(), dirListing(t, state))
	}
}

func TestStatusUninitializedAndSeeded(t *testing.T) {
	dir := t.TempDir()
	config := writeTestConfig(t, dir, nil)
	state := makeStateDir(t)
	var out bytes.Buffer
	code := runMain([]string{"status", "--config", config, "--state-dir", state},
		nil, &out, &bytes.Buffer{}, runDeps{})
	if code != 0 || !strings.Contains(out.String(), `"state":"uninitialized"`) {
		t.Fatalf("uninitialized: code=%d out=%q", code, out.String())
	}
	seedCreds(t, state, nil)
	out.Reset()
	code = runMain([]string{"status", "--config", config, "--state-dir", state},
		nil, &out, &bytes.Buffer{}, runDeps{})
	if code != 0 || !strings.Contains(out.String(), `"state":"new"`) ||
		!strings.Contains(out.String(), `"next_action":"begin"`) {
		t.Fatalf("seeded: code=%d out=%q", code, out.String())
	}
}

// The committed sample config (the pilot config format, synthetic
// values) must load and drive a status call end to end. Like a real
// install, the file is placed with 0600 permissions first (the
// loader's private-file gate rejects anything looser).
func TestSampleConfigLoads(t *testing.T) {
	sample := filepath.Join("..", "..", "fixtures", "agent", "sample_config.json")
	raw, err := os.ReadFile(sample)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	config := filepath.Join(dir, "config.json")
	if err := os.WriteFile(config, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := connectivity.LoadConfigFile(config, map[string]bool{
		"automatic_network": true, "node_zone": true, "connector": true,
		"interval_seconds": true}); err != nil {
		t.Fatalf("sample config does not load: %v", err)
	}
	state := makeStateDir(t)
	seedCreds(t, state, nil)
	var out bytes.Buffer
	code := runMain([]string{"status", "--config", config, "--state-dir", state},
		nil, &out, &bytes.Buffer{}, runDeps{})
	if code != 0 {
		t.Fatalf("sample config status exit = %d, out = %q", code, out.String())
	}
	if !strings.Contains(out.String(), `"state":"new"`) {
		t.Fatalf("sample config status = %q", out.String())
	}
}

// Observe + complete: the code exchange must be blocked before the
// network, the run must fail with the CLI's fixed error object, and
// the real credentials must be byte-identical afterwards.
func TestObserveCompleteBlocked(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	dir := t.TempDir()
	config := writeTestConfig(t, dir, nil)
	state := makeStateDir(t)
	seedCreds(t, state, func(rec *connectivity.Record) {
		rec.Set("phase", "pending")
		rec.Set("request_id", "00000000-0000-0000-0000-000000000001")
		rec.Set("state", "state-bench-1")
	})
	before := credsHash(t, state)
	listingBefore := strings.Join(dirListing(t, state), ",")
	rt := &recordRT{handler: func(*http.Request) (*http.Response, error) {
		return jsonResp(200, `{"access_token":"should-never-be-used"}`), nil
	}}
	stdin := strings.NewReader(fmt.Sprintf(`{"code":%q,"state":"state-bench-1"}`,
		strings.Repeat("A", 43)))
	var out, errBuf bytes.Buffer
	code := runMain([]string{"complete", "--config", config, "--state-dir", state,
		"--apply", "--observe"}, stdin, &out, &errBuf, runDeps{roundTripper: rt})
	if code != 1 {
		t.Fatalf("observe complete exit = %d, out = %q", code, out.String())
	}
	if !strings.Contains(out.String(), `"error":"instance_agent_unavailable"`) {
		t.Fatalf("observe complete out = %q", out.String())
	}
	if len(rt.requests()) != 0 {
		t.Fatalf("blocked request reached the network: %v", rt.requests())
	}
	if !strings.Contains(errBuf.String(), "blocked 1 request(s) [token x1]") {
		t.Fatalf("observe summary = %q", errBuf.String())
	}
	if after := credsHash(t, state); after != before {
		t.Fatalf("real credentials changed under observe: %s -> %s", before, after)
	}
	if names := dirListing(t, state); strings.Join(names, ",") != listingBefore {
		t.Fatalf("real state dir changed under observe: %v -> %v", listingBefore, names)
	}
	if left := dirListing(t, os.Getenv("TMPDIR")); len(left) != 0 {
		t.Fatalf("shadow state not discarded: %v", left)
	}
}

// Observe + tick with a valid access token: the heartbeat is forwarded
// (and fails against the scripted center), nothing else is sent, and
// the real state dir is untouched.
func TestObserveTickForwardsHeartbeatOnly(t *testing.T) {
	dir := t.TempDir()
	config := writeTestConfig(t, dir, nil)
	state := makeStateDir(t)
	seedCreds(t, state, setReady(func(rec *connectivity.Record) {
		rec.Set("access_expires_at", (time.Now().Unix()+3600)*1000)
	}))
	before := credsHash(t, state)
	listingBefore := strings.Join(dirListing(t, state), ",")
	rt := &recordRT{handler: func(req *http.Request) (*http.Response, error) {
		if req.URL.Path == licensing.HeartbeatPath {
			return jsonResp(403, `{}`), nil
		}
		return jsonResp(404, `{"error":"not_found"}`), nil
	}}
	var out, errBuf bytes.Buffer
	code := runMain([]string{"tick", "--config", config, "--state-dir", state,
		"--apply", "--observe"}, nil, &out, &errBuf, runDeps{roundTripper: rt})
	if code != 0 {
		t.Fatalf("observe tick exit = %d, out = %q", code, out.String())
	}
	if !strings.Contains(out.String(), `"state":"failed"`) {
		t.Fatalf("observe tick out = %q", out.String())
	}
	reqs := rt.requests()
	if len(reqs) != 1 || reqs[0] != "POST "+licensing.HeartbeatPath {
		t.Fatalf("observe tick requests = %v", reqs)
	}
	if !strings.Contains(errBuf.String(), "blocked 0 request(s)") ||
		!strings.Contains(errBuf.String(), "responses 1 request(s) [POST /instance/v1/heartbeat 403 x1]") {
		t.Fatalf("observe summary = %q", errBuf.String())
	}
	if after := credsHash(t, state); after != before {
		t.Fatal("real credentials changed under observe tick")
	}
	if names := dirListing(t, state); strings.Join(names, ",") != listingBefore {
		t.Fatalf("real state dir changed under observe tick: %v -> %v", listingBefore, names)
	}
}

// Observe + tick with an expired access token: the refresh grant is a
// token request and must be blocked; the heartbeat never goes out.
func TestObserveTickBlocksRefresh(t *testing.T) {
	dir := t.TempDir()
	config := writeTestConfig(t, dir, nil)
	state := makeStateDir(t)
	seedCreds(t, state, setReady(func(rec *connectivity.Record) {
		rec.Set("access_expires_at", (time.Now().Unix()-60)*1000)
	}))
	rt := &recordRT{}
	var out, errBuf bytes.Buffer
	code := runMain([]string{"tick", "--config", config, "--state-dir", state,
		"--apply", "--observe"}, nil, &out, &errBuf, runDeps{roundTripper: rt})
	if code != 0 {
		t.Fatalf("observe tick (expired) exit = %d, out = %q", code, out.String())
	}
	if len(rt.requests()) != 0 {
		t.Fatalf("requests reached the network under observe refresh: %v", rt.requests())
	}
	if !strings.Contains(errBuf.String(), "blocked 1 request(s) [token x1]") {
		t.Fatalf("observe summary = %q", errBuf.String())
	}
}

// SIGTERM during the run loop's backoff wait ends the loop promptly
// with the final status line and exit 0.
func TestSignalStopsRun(t *testing.T) {
	dir := t.TempDir()
	config := writeTestConfig(t, dir, nil)
	state := makeStateDir(t)
	seedCreds(t, state, setReady(func(rec *connectivity.Record) {
		rec.Set("access_expires_at", (time.Now().Unix()+3600)*1000)
	}))
	rt := &recordRT{handler: func(*http.Request) (*http.Response, error) {
		return nil, fmt.Errorf("connection refused")
	}}
	sigs := make(chan os.Signal, 1)
	var out bytes.Buffer
	done := make(chan int, 1)
	go func() {
		done <- runMain([]string{"run", "--config", config, "--state-dir", state, "--apply"},
			nil, &out, &bytes.Buffer{}, runDeps{
				signals: sigs, roundTripper: rt,
				rand: func() float64 { return 0.5 },
			})
	}()
	time.Sleep(300 * time.Millisecond)
	sigs <- syscall.SIGTERM
	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("run after SIGTERM exit = %d, out = %q", code, out.String())
		}
		if !strings.Contains(out.String(), `"state":"failed"`) {
			t.Fatalf("run final line = %q", out.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("run did not stop within 5s of SIGTERM")
	}
}

// SIGTERM while the first heartbeat request is still in flight (a slow
// start, or the GitHub race runner reaching the fixed 300ms signal
// above before the loop parks in its wait): the tick finishes, the
// loop stops with exit 0 and its final status, as in Python agent_cli.
// Before the fix the signal also cancelled the run context and the
// stop surfaced as {"error":"instance_agent_unavailable"} exit 1.
func TestSignalDuringInflightHeartbeatStopsRun(t *testing.T) {
	dir := t.TempDir()
	config := writeTestConfig(t, dir, nil)
	state := makeStateDir(t)
	seedCreds(t, state, setReady(func(rec *connectivity.Record) {
		rec.Set("access_expires_at", (time.Now().Unix()+3600)*1000)
	}))
	entered := make(chan struct{}, 8)
	release := make(chan struct{})
	rt := &recordRT{handler: func(*http.Request) (*http.Response, error) {
		entered <- struct{}{}
		<-release
		return nil, fmt.Errorf("connection refused")
	}}
	sigs := make(chan os.Signal, 1)
	var out bytes.Buffer
	done := make(chan int, 1)
	go func() {
		done <- runMain([]string{"run", "--config", config, "--state-dir", state, "--apply"},
			nil, &out, &bytes.Buffer{}, runDeps{
				signals: sigs, roundTripper: rt,
				rand: func() float64 { return 0.5 },
			})
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("first heartbeat request never started")
	}
	sigs <- syscall.SIGTERM
	// Let the signal goroutine act before the request returns.
	time.Sleep(50 * time.Millisecond)
	close(release)
	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("run after in-flight SIGTERM exit = %d, out = %q", code, out.String())
		}
		if !strings.Contains(out.String(), `"state":"failed"`) {
			t.Fatalf("run final line = %q", out.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("run did not stop within 5s of in-flight SIGTERM")
	}
	if n := len(rt.requests()); n != 1 {
		t.Fatalf("heartbeat requests after stop = %d, want 1", n)
	}
}

// --no-rotate (Q47 cutover check, default off): tick with an access token
// inside the rotation window sends nothing and leaves the real state
// byte-identical; with a valid token the heartbeat goes out normally.
func TestNoRotateTickNeverRotates(t *testing.T) {
	if o, err := parseArgs([]string{"run", "--config", "c", "--state-dir", "s"}); err != nil || o.noRotate {
		t.Fatalf("--no-rotate must default off: %+v %v", o, err)
	}
	dir := t.TempDir()
	config := writeTestConfig(t, dir, nil)
	state := makeStateDir(t)
	seedCreds(t, state, setReady(func(rec *connectivity.Record) {
		rec.Set("access_expires_at", (time.Now().Unix()+5)*1000)
	}))
	before := credsHash(t, state)
	rt := &recordRT{}
	var out bytes.Buffer
	code := runMain([]string{"tick", "--config", config, "--state-dir", state, "--apply", "--no-rotate"},
		nil, &out, &bytes.Buffer{}, runDeps{roundTripper: rt})
	if code != 0 || !strings.Contains(out.String(), `"state":"failed"`) {
		t.Fatalf("no-rotate tick exit = %d, out = %q", code, out.String())
	}
	if len(rt.requests()) != 0 {
		t.Fatalf("no-rotate sent %v", rt.requests())
	}
	if after := credsHash(t, state); after != before {
		t.Fatal("no-rotate changed the credentials")
	}
	seedCreds(t, state, setReady(func(rec *connectivity.Record) {
		rec.Set("access_expires_at", (time.Now().Unix()+3600)*1000)
	}))
	rt2 := &recordRT{handler: func(req *http.Request) (*http.Response, error) {
		return jsonResp(403, `{}`), nil
	}}
	runMain([]string{"tick", "--config", config, "--state-dir", state, "--apply", "--no-rotate"},
		nil, &bytes.Buffer{}, &bytes.Buffer{}, runDeps{roundTripper: rt2})
	if reqs := rt2.requests(); len(reqs) != 1 || reqs[0] != "POST "+licensing.HeartbeatPath {
		t.Fatalf("no-rotate valid-token tick requests = %v", reqs)
	}
}

// rotation_reconcile is accepted as in agent_cli (bool only). Absent or
// false, an expiring tick sends Python's legacy 3-field refresh; true
// sends the 4-field body with rotation_id.
func TestRotationReconcileConfigKey(t *testing.T) {
	for _, tc := range []struct {
		value any
		keys  string
		code  int
	}{{nil, "client_id,grant_type,refresh_token", 0}, {false, "client_id,grant_type,refresh_token", 0},
		{true, "client_id,grant_type,refresh_token,rotation_id", 0}, {"yes", "", 1}} {
		dir := t.TempDir()
		extra := map[string]any{}
		if tc.value != nil {
			extra["rotation_reconcile"] = tc.value
		}
		config := writeTestConfig(t, dir, extra)
		state := makeStateDir(t)
		seedCreds(t, state, setReady(func(rec *connectivity.Record) {
			rec.Set("access_expires_at", (time.Now().Unix()+5)*1000)
		}))
		var keys string
		rt := &recordRT{handler: func(req *http.Request) (*http.Response, error) {
			if req.URL.Path == licensing.TokenPath {
				var m map[string]any
				_ = json.NewDecoder(req.Body).Decode(&m)
				ks := make([]string, 0, len(m))
				for k := range m {
					ks = append(ks, k)
				}
				sort.Strings(ks)
				keys = strings.Join(ks, ",")
			}
			return jsonResp(400, `{"error":"invalid_grant"}`), nil
		}}
		code := runMain([]string{"tick", "--config", config, "--state-dir", state, "--apply"},
			nil, &bytes.Buffer{}, &bytes.Buffer{}, runDeps{roundTripper: rt})
		if code != tc.code || keys != tc.keys {
			t.Fatalf("rotation_reconcile=%v: exit %d keys %q, want %d %q", tc.value, code, keys, tc.code, tc.keys)
		}
	}
}
