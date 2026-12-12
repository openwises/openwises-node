// agent_test.go: translations of test_agent_load_opt (A3/A4/B2 agent parts),
// test_instance_agent_loop, and agent_cli status/plan/init/tick behavior.
package agent

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"openwises/platform/internal/nodeconnectivity"
	"openwises/platform/internal/nodelicensing"
)

type fakeRefresher struct {
	states []string
	calls  int
	onCall func()
	leases []*licensing.Lease
}

func (f *fakeRefresher) Refresh(ctx context.Context) licensing.RefreshResult {
	f.calls++
	if f.onCall != nil {
		f.onCall()
	}
	state := "failed"
	if f.calls-1 < len(f.states) {
		state = f.states[f.calls-1]
	}
	var lease *licensing.Lease
	if state == "accepted" {
		lease = &licensing.Lease{}
		if f.calls-1 < len(f.leases) && f.leases[f.calls-1] != nil {
			lease = f.leases[f.calls-1]
		}
	}
	return licensing.RefreshResult{State: state, Lease: lease}
}

func recordWait(delays *[]float64, stopAfter int) WaitFunc {
	return func(stop <-chan struct{}, seconds float64) bool {
		*delays = append(*delays, seconds)
		return len(*delays) >= stopAfter
	}
}

func mustAgent(t *testing.T, factory func() (HeartbeatRefresher, error), interval float64, onVerified OnVerifiedFunc, wait WaitFunc, randFunc func() float64) *LicenseHeartbeatAgent {
	t.Helper()
	a, err := NewLicenseHeartbeatAgent(factory, true, interval, onVerified, wait, randFunc, nil)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestAgentBackoffSequence(t *testing.T) {
	// A3 with rand()=0.5 (jitter factor exactly 1.0), interval 90:
	// [failed x4, accepted, failed] -> delays [60,120,240,240,90,60].
	refresher := &fakeRefresher{states: []string{"failed", "failed", "failed", "failed", "accepted", "failed"}}
	var delays []float64
	a := mustAgent(t, func() (HeartbeatRefresher, error) { return refresher, nil },
		90, nil, recordWait(&delays, 6), func() float64 { return 0.5 })
	status, err := a.Run(context.Background(), make(chan struct{}))
	if err != nil {
		t.Fatal(err)
	}
	want := []float64{60, 120, 240, 240, 90, 60}
	if len(delays) != len(want) {
		t.Fatalf("delays = %v", delays)
	}
	for i, d := range want {
		if delays[i] != d {
			t.Fatalf("delay[%d] = %v, want %v (all %v)", i, delays[i], d, delays)
		}
	}
	if status.State != "failed" || status.Accepted != 1 || status.Failed != 5 {
		t.Fatalf("final = %+v", status)
	}
	if a.Running() {
		t.Fatal("still running after Run returned")
	}
}

func TestAgentDisabledAndBusy(t *testing.T) {
	called := 0
	factory := func() (HeartbeatRefresher, error) {
		called++
		return &fakeRefresher{states: []string{"accepted"}}, nil
	}
	disabled, err := NewLicenseHeartbeatAgent(factory, false, 60, nil,
		recordWait(new([]float64), 1), func() float64 { return 0.5 }, nil)
	if err != nil {
		t.Fatal(err)
	}
	if st, _ := disabled.Tick(context.Background()); st.State != "disabled" {
		t.Fatalf("disabled tick = %+v", st)
	}
	if st, _ := disabled.Run(context.Background(), make(chan struct{})); st.State != "disabled" {
		t.Fatalf("disabled run = %+v", st)
	}
	if called != 0 {
		t.Fatalf("disabled agent constructed the client %d times", called)
	}

	// Busy: a second Run while the first is blocked in wait.
	stop := make(chan struct{})
	waitStarted := make(chan struct{}, 1)
	wait := func(s <-chan struct{}, seconds float64) bool {
		select {
		case waitStarted <- struct{}{}:
		default:
		}
		<-s
		return true
	}
	a := mustAgent(t, func() (HeartbeatRefresher, error) {
		return &fakeRefresher{states: []string{"accepted"}}, nil
	}, 60, nil, wait, func() float64 { return 0.5 })
	done := make(chan AgentStatus, 1)
	go func() {
		st, _ := a.Run(context.Background(), stop)
		done <- st
	}()
	<-waitStarted
	if st, _ := a.Run(context.Background(), stop); st.State != "busy" {
		t.Fatalf("concurrent run = %+v", st)
	}
	close(stop)
	st := <-done
	if st.State != "accepted" || a.Running() {
		t.Fatalf("first run = %+v, running=%v", st, a.Running())
	}
}

func TestAgentObserverErrorSwallowed(t *testing.T) {
	observerErr := fmt.Errorf("observer boom")
	observerCalls := 0
	onVerified := func(ctx context.Context, lease *licensing.Lease) error {
		observerCalls++
		return observerErr
	}
	refresher := &fakeRefresher{states: []string{"accepted"}}
	a := mustAgent(t, func() (HeartbeatRefresher, error) { return refresher, nil },
		60, onVerified, recordWait(new([]float64), 1), func() float64 { return 0.5 })
	st, err := a.Tick(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if st.State != "accepted" || st.Accepted != 1 || observerCalls != 1 {
		t.Fatalf("tick = %+v, observer calls %d", st, observerCalls)
	}
}

func TestAgentCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	refresher := &fakeRefresher{states: []string{"failed"}, onCall: cancel}
	a := mustAgent(t, func() (HeartbeatRefresher, error) { return refresher, nil },
		60, nil, recordWait(new([]float64), 10), func() float64 { return 0.5 })
	if _, err := a.Run(ctx, make(chan struct{})); err == nil {
		t.Fatal("cancelled run returned nil error")
	}
	if a.Running() {
		t.Fatal("still running after cancellation")
	}
}

func TestAgentIntervalValidation(t *testing.T) {
	factory := func() (HeartbeatRefresher, error) { return &fakeRefresher{}, nil }
	wait := recordWait(new([]float64), 1)
	for _, ok := range []float64{30, 240, 3600} {
		if _, err := NewLicenseHeartbeatAgent(factory, true, ok, nil, wait, func() float64 { return 0.5 }, nil); err != nil {
			t.Fatalf("interval %v rejected: %v", ok, err)
		}
	}
	for _, bad := range []float64{0, 1, 29, 3601, math.NaN()} {
		if _, err := NewLicenseHeartbeatAgent(factory, true, bad, nil, wait, func() float64 { return 0.5 }, nil); err == nil {
			t.Fatalf("interval %v accepted", bad)
		}
	}
	if _, err := NewLicenseHeartbeatAgent(nil, true, 60, nil, wait, func() float64 { return 0.5 }, nil); err == nil {
		t.Fatal("nil factory accepted")
	}
	if _, err := NewLicenseHeartbeatAgent(factory, true, 60, nil, nil, func() float64 { return 0.5 }, nil); err == nil {
		t.Fatal("nil wait accepted")
	}
}

func TestAgentBoundedLoop(t *testing.T) {
	// Default-interval loop: wait calls [60, 60], accepted 2.
	refresher := &fakeRefresher{states: []string{"accepted", "accepted"}}
	var delays []float64
	a := mustAgent(t, func() (HeartbeatRefresher, error) { return refresher, nil },
		60, nil, recordWait(&delays, 2), func() float64 { return 0.5 })
	st, err := a.Run(context.Background(), make(chan struct{}))
	if err != nil {
		t.Fatal(err)
	}
	if len(delays) != 2 || delays[0] != 60 || delays[1] != 60 {
		t.Fatalf("delays = %v", delays)
	}
	if st.State != "accepted" || st.Accepted != 2 || a.Running() {
		t.Fatalf("run = %+v, running=%v", st, a.Running())
	}
}

func TestAgentTelemetryOnlyCountsAndCategories(t *testing.T) {
	// A4: persists across close/reopen; only categories, never text.
	path := filepath.Join(t.TempDir(), "agent-telemetry.sqlite")
	clockVal := 2000000000.0
	clock := func() float64 { return clockVal }
	tel, err := NewTelemetry(path, clock)
	if err != nil {
		t.Fatal(err)
	}
	tel.RecordHeartbeat("accepted")
	tel.RecordHeartbeat("accepted")
	tel.RecordHeartbeat("failed")
	tel.RecordReporter("reported", "ConnectionError")
	tel.RecordReporter("reported", "")
	tel.RecordStep("report", 0.25)
	tel.RecordStep("connector", 1.5)
	sum := tel.Summary()
	if sum.HeartbeatAccepted != 2 || sum.HeartbeatFailed != 1 ||
		sum.HeartbeatState == nil || *sum.HeartbeatState != "failed" ||
		sum.ReporterState == nil || *sum.ReporterState != "reported" ||
		sum.LastErrorCategory != nil || sum.LastOkAt == nil || *sum.LastOkAt != int64(clockVal) ||
		sum.StepsMs["report"] != 250.0 || sum.StepsMs["connector"] != 1500.0 {
		t.Fatalf("summary = %+v", sum)
	}
	raw, _ := json.Marshal(sum)
	if strings.Contains(string(raw), "sensitive") {
		t.Fatal("summary leaks payload text")
	}
	if err := tel.Close(); err != nil {
		t.Fatal(err)
	}
	tel2, err := NewTelemetry(path, clock)
	if err != nil {
		t.Fatal(err)
	}
	defer tel2.Close()
	sum2 := tel2.Summary()
	if sum2.HeartbeatAccepted != 2 || sum2.HeartbeatFailed != 1 ||
		sum2.StepsMs["report"] != 250.0 {
		t.Fatalf("reopened summary = %+v", sum2)
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(path), "heartbeat.sqlite")); !os.IsNotExist(err) {
		t.Fatal("telemetry created heartbeat.sqlite")
	}
}

// --- CLI ---

func testECJWK(t *testing.T) (map[string]any, *ecdsa.PrivateKey) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	enc := func(v *big.Int) string {
		b := v.Bytes()
		padded := make([]byte, 32)
		copy(padded[32-len(b):], b)
		return base64.RawURLEncoding.EncodeToString(padded)
	}
	return map[string]any{"kty": "EC", "crv": "P-256",
		"x": enc(priv.PublicKey.X), "y": enc(priv.PublicKey.Y)}, priv
}

func writeCLIConfig(t *testing.T, dir string, extra map[string]any) string {
	t.Helper()
	jwk, _ := testECJWK(t)
	cfg := map[string]any{
		"origin":  "https://license.example.invalid",
		"site_id": "6d7b5f68-69d2-4d27-bb39-2d105a2143ca",
		"binding": map[string]any{
			"owner_id": "00000000000000000000000000000001",
			"order_id": "order-A", "license_id": "license-A", "instance_id": "instance-A"},
		"receipt_keys": map[string]any{"key1": jwk},
	}
	for k, v := range extra {
		cfg[k] = v
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func runCLI(t *testing.T, cfg AgentCLIConfig) (int, string) {
	t.Helper()
	var buf bytes.Buffer
	cfg.Stdout = &buf
	code := RunAgentCLI(cfg)
	return code, strings.TrimSpace(buf.String())
}

func TestCLIPlanModeHasZeroSideEffects(t *testing.T) {
	root := t.TempDir()
	cfgPath := writeCLIConfig(t, filepath.Join(root, "cfg"), nil)
	stateDir := filepath.Join(root, "state")
	code, out := runCLI(t, AgentCLIConfig{ConfigPath: cfgPath, StateDir: stateDir,
		Command: "init", Apply: false})
	if code != 0 {
		t.Fatalf("plan exit = %d, out %s", code, out)
	}
	if out != `{"state":"plan","command":"init","services_started":false}` {
		t.Fatalf("plan output = %s", out)
	}
	if _, err := os.Stat(stateDir); !os.IsNotExist(err) {
		t.Fatal("plan mode created the state dir")
	}
}

func TestCLIInitAndStatus(t *testing.T) {
	root := t.TempDir()
	cfgPath := writeCLIConfig(t, filepath.Join(root, "cfg"), nil)
	stateDir := filepath.Join(root, "state")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	code, out := runCLI(t, AgentCLIConfig{ConfigPath: cfgPath, StateDir: stateDir,
		Command: "init", Apply: true})
	if code != 0 || out != `{"state":"new"}` {
		t.Fatalf("init = %d %s", code, out)
	}
	credPath := filepath.Join(stateDir, "credentials.json")
	if st, err := os.Stat(credPath); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("credentials file = %v, %v", st, err)
	}
	code, out = runCLI(t, AgentCLIConfig{ConfigPath: cfgPath, StateDir: stateDir,
		Command: "status", Apply: true})
	if code != 0 {
		t.Fatalf("status exit = %d", code)
	}
	var status map[string]any
	if err := json.Unmarshal([]byte(out), &status); err != nil {
		t.Fatal(err)
	}
	if status["state"] != "new" || status["connected"] != false ||
		status["next_action"] != "begin" || status["recovery"] != false {
		t.Fatalf("status = %s", out)
	}
	// Status works without --apply too.
	code, out = runCLI(t, AgentCLIConfig{ConfigPath: cfgPath, StateDir: stateDir,
		Command: "status", Apply: false})
	if code != 0 {
		t.Fatalf("status (no apply) exit = %d", code)
	}
}

func TestCLIStatusMatrix(t *testing.T) {
	// The nine pinned local_status shapes, via ComputeLocalStatus.
	root := t.TempDir()
	// MkdirAll on an existing dir does not chmod it; TempDir dirs
	// are 0755, but credential parents must be 0700.
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	binding := &licensing.Binding{OwnerID: "00000000000000000000000000000001",
		OrderID: "order-A", LicenseID: "license-A", InstanceID: "instance-A"}
	creds, err := connectivity.NewAgentCredentials(filepath.Join(root, "credentials.json"),
		"https://license.example.invalid", "6d7b5f68-69d2-4d27-bb39-2d105a2143ca",
		binding, func() float64 { return 2000000000 })
	if err != nil {
		t.Fatal(err)
	}
	// Uninitialized: no file at all.
	st, err := ComputeLocalStatus(creds, root)
	if err != nil {
		t.Fatal(err)
	}
	if st.State != "uninitialized" || st.Connected || st.LockReason == nil ||
		*st.LockReason != "not_initialized" || st.NextAction == nil || *st.NextAction != "init" {
		t.Fatalf("uninitialized = %+v", st)
	}
	setPhase := func(phase string, extra func(rec *connectivity.Record)) {
		if _, err := creds.Initialize(); err != nil {
			t.Fatal(err)
		}
		if err := creds.Locked(func() error {
			rec, err := creds.Read()
			if err != nil {
				return err
			}
			// Reset per-case state so subtests cannot leak
			// amb_count / request_id / recovery into each other.
			rec.Pop("amb_count")
			rec.Pop("request_id")
			rec.Pop("recovery")
			rec.Set("phase", phase)
			if extra != nil {
				extra(rec)
			}
			return creds.Write(rec)
		}); err != nil {
			t.Fatal(err)
		}
	}
	cases := []struct {
		name      string
		phase     string
		extra     func(rec *connectivity.Record)
		wantLock  *string
		wantNext  *string
		wantConn  bool
		wantRecov bool
	}{
		{"rotating_amb3", "rotating", func(r *connectivity.Record) { r.Set("amb_count", int64(3)) },
			strPtr("token_rotation_ambiguous"), strPtr("run_recover"), false, false},
		{"rotating_amb0", "rotating", nil,
			strPtr("token_rotation_ambiguous"), strPtr("run_recover"), false, false},
		{"rotating_amb1", "rotating", func(r *connectivity.Record) { r.Set("amb_count", int64(1)) },
			strPtr("token_rotation_ambiguous"), strPtr("retry_window_open"), false, false},
		{"pending_no_request", "pending", func(r *connectivity.Record) { r.Pop("request_id") },
			strPtr("enrollment_ambiguous"), strPtr("run_recover"), false, false},
		{"pending_with_request", "pending", func(r *connectivity.Record) { r.Set("request_id", "6d7b5f68-69d2-4d27-bb39-2d105a2143ca") },
			nil, strPtr("owner_confirmation_required"), false, false},
		{"new_recovery", "new", func(r *connectivity.Record) { r.Set("recovery", true) },
			nil, strPtr("owner_confirmation_required"), false, true},
		{"ready", "ready", func(r *connectivity.Record) { r.Pop("recovery") }, nil, nil, true, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			setPhase(tc.phase, tc.extra)
			st, err := ComputeLocalStatus(creds, root)
			if err != nil {
				t.Fatal(err)
			}
			if st.State != tc.phase || st.Connected != tc.wantConn || st.Recovery != tc.wantRecov {
				t.Fatalf("status = %+v", st)
			}
			if !strEq(st.LockReason, tc.wantLock) || !strEq(st.NextAction, tc.wantNext) {
				t.Fatalf("lock/next = %v/%v, want %v/%v", strVal(st.LockReason), strVal(st.NextAction), strVal(tc.wantLock), strVal(tc.wantNext))
			}
		})
	}
	// Ready + heartbeat.sqlite present adds null last_* fields.
	journal, err := licensing.NewStateJournal(filepath.Join(root, "heartbeat.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	_ = journal
	setPhase("ready", nil)
	st, err = ComputeLocalStatus(creds, root)
	if err != nil {
		t.Fatal(err)
	}
	if !st.HasHeartbeatFile || st.LastHeartbeatSequence != nil || st.LastHeartbeatAt != nil {
		t.Fatalf("journal status = %+v", st)
	}
}

func strPtr(s string) *string { return &s }

func strVal(p *string) string {
	if p == nil {
		return "<nil>"
	}
	return *p
}

func strEq(a, b *string) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

func TestCLITickUnenrolled(t *testing.T) {
	// B2: tick on an unenrolled synthetic instance exits 0 with
	// {'state':'failed'} and a telemetry summary, creating both files.
	root := t.TempDir()
	cfgPath := writeCLIConfig(t, filepath.Join(root, "cfg"), nil)
	stateDir := filepath.Join(root, "state")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if code, out := runCLI(t, AgentCLIConfig{ConfigPath: cfgPath, StateDir: stateDir,
		Command: "init", Apply: true}); code != 0 {
		t.Fatalf("init = %d %s", code, out)
	}
	code, out := runCLI(t, AgentCLIConfig{ConfigPath: cfgPath, StateDir: stateDir,
		Command: "tick", Apply: true})
	if code != 0 {
		t.Fatalf("tick exit = %d, out %s", code, out)
	}
	var result map[string]any
	if err := json.Unmarshal([]byte(out), &result); err != nil {
		t.Fatal(err)
	}
	if result["state"] != "failed" {
		t.Fatalf("tick = %s", out)
	}
	tel, ok := result["telemetry"].(map[string]any)
	if !ok || tel["heartbeat_failed"] != float64(1) {
		t.Fatalf("telemetry = %v", result["telemetry"])
	}
	if _, err := os.Stat(filepath.Join(stateDir, "heartbeat.sqlite")); err != nil {
		t.Fatalf("heartbeat.sqlite missing: %v", err)
	}
	if _, err := os.Stat(filepath.Join(stateDir, "agent-telemetry.sqlite")); err != nil {
		t.Fatalf("agent-telemetry.sqlite missing: %v", err)
	}
}

func TestCLIFailureObject(t *testing.T) {
	root := t.TempDir()
	cfgPath := writeCLIConfig(t, filepath.Join(root, "cfg"), nil)
	stateDir := filepath.Join(root, "state")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	// Tick with no credentials file at all: Refresh fails cleanly, so
	// the CLI still exits 0 with state failed (not the error object).
	code, out := runCLI(t, AgentCLIConfig{ConfigPath: cfgPath, StateDir: stateDir,
		Command: "tick", Apply: true})
	if code != 0 {
		t.Fatalf("tick without credentials exit = %d, out %s", code, out)
	}
	var noCred map[string]any
	if err := json.Unmarshal([]byte(out), &noCred); err != nil || noCred["state"] != "failed" {
		t.Fatalf("tick without credentials = %s", out)
	}
	// Tick failure (bad receipt key shape): fixed error object, exit 1,
	// no exception text, no secrets.
	badCfgPath := writeCLIConfig(t, filepath.Join(root, "badcfg"), map[string]any{
		"receipt_keys": map[string]any{"key1": map[string]any{
			"kty": "RSA", "crv": "P-256", "x": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
			"y": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}}})
	code, out = runCLI(t, AgentCLIConfig{ConfigPath: badCfgPath, StateDir: stateDir,
		Command: "tick", Apply: true})
	if code != 1 || out != `{"error":"instance_agent_unavailable"}` {
		t.Fatalf("tick failure = %d %s", code, out)
	}
	// Complete with a wrong-shape stdin object: same fixed object.
	if code, out := runCLI(t, AgentCLIConfig{ConfigPath: cfgPath, StateDir: stateDir,
		Command: "init", Apply: true}); code != 0 {
		t.Fatalf("init = %d %s", code, out)
	}
	code, out = runCLI(t, AgentCLIConfig{ConfigPath: cfgPath, StateDir: stateDir,
		Command: "complete", Apply: true, Stdin: strings.NewReader(`{"code":"x"}`)})
	if code != 1 || out != `{"error":"instance_agent_unavailable"}` {
		t.Fatalf("complete shape = %d %s", code, out)
	}
	// Unknown command: same fixed object.
	code, out = runCLI(t, AgentCLIConfig{ConfigPath: cfgPath, StateDir: stateDir,
		Command: "bogus", Apply: true})
	if code != 1 || out != `{"error":"instance_agent_unavailable"}` {
		t.Fatalf("bogus command = %d %s", code, out)
	}
}
