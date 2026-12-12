package agent

// #26 self-recovery wiring: RotationScheduler hook (fakes) and the CLI
// config key / self-recover command / status field.

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"openwises/platform/internal/legacybrand"
	"openwises/platform/internal/nodeconnectivity"
)

type fakeRotator struct {
	outs []connectivity.RotationOutcome
}

func (f *fakeRotator) ReconcileRotation(context.Context) (connectivity.RotationOutcome, error) {
	out := f.outs[0]
	if len(f.outs) > 1 {
		f.outs = f.outs[1:]
	}
	return out, nil
}

func TestSchedulerSelfRecoveryOnlyInRunRecoverStates(t *testing.T) {
	for _, tc := range []struct {
		state string
		calls int
	}{
		{connectivity.RotationFailed, 1}, {connectivity.RotationLegacy, 1},
		{connectivity.RotationNotRotating, 0}, {connectivity.RotationNotDue, 0},
		{connectivity.RotationAmbiguous, 0}, {connectivity.RotationBusy, 0},
		{connectivity.RotationDisabled, 0}, {connectivity.RotationReady, 0},
	} {
		calls := 0
		s := NewRotationScheduler(&fakeRotator{outs: []connectivity.RotationOutcome{{State: tc.state}}}, nil, nil)
		s.SetSelfRecovery(func(context.Context) (connectivity.SelfRecoveryOutcome, error) {
			calls++
			return connectivity.SelfRecoveryOutcome{State: connectivity.SelfRecoveryNotDue}, nil
		})
		out, err := s.Step(context.Background())
		if err != nil || calls != tc.calls || out.State != tc.state {
			t.Fatalf("%s: calls %d out %+v err %v", tc.state, calls, out, err)
		}
	}
}

func TestSchedulerSelfRecoveredCountsAsAdoption(t *testing.T) {
	woke := 0
	s := NewRotationScheduler(&fakeRotator{outs: []connectivity.RotationOutcome{{State: connectivity.RotationFailed, Code: "window_closed"}}},
		nil, func(context.Context) { woke++ })
	s.SetSelfRecovery(func(context.Context) (connectivity.SelfRecoveryOutcome, error) {
		return connectivity.SelfRecoveryOutcome{State: connectivity.SelfRecoveryRecovered}, nil
	})
	out, err := s.Step(context.Background())
	if err != nil || out.State != connectivity.RotationReady || out.Code != "self_recovered" || woke != 1 {
		t.Fatalf("out %+v err %v woke %d", out, err, woke)
	}
	if _, adopted, _ := s.Stats(); adopted != 1 {
		t.Fatal("not counted as adoption")
	}
	// Owner-required keeps the run_recover outcome and does not wake.
	s2 := NewRotationScheduler(&fakeRotator{outs: []connectivity.RotationOutcome{{State: connectivity.RotationLegacy}}},
		nil, func(context.Context) { woke++ })
	s2.SetSelfRecovery(func(context.Context) (connectivity.SelfRecoveryOutcome, error) {
		return connectivity.SelfRecoveryOutcome{State: connectivity.SelfRecoveryOwnerRequired}, nil
	})
	if out, _ := s2.Step(context.Background()); out.State != connectivity.RotationLegacy || woke != 1 {
		t.Fatalf("owner-required %+v woke %d", out, woke)
	}
}

// cliStuck initializes credentials and puts them in the legacy rotating
// (run_recover) state.
func cliStuck(t *testing.T, extra map[string]any) (string, string) {
	t.Helper()
	root := t.TempDir()
	cfgPath := writeCLIConfig(t, filepath.Join(root, "cfg"), extra)
	stateDir := filepath.Join(root, "state")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if code, out := runCLI(t, AgentCLIConfig{ConfigPath: cfgPath, StateDir: stateDir, Command: "init", Apply: true}); code != 0 {
		t.Fatalf("init %s", out)
	}
	path := filepath.Join(stateDir, "credentials.json")
	raw, _ := legacybrand.ReadFixture(path)
	raw = []byte(strings.Replace(string(raw), `"phase":"new"`, `"phase":"rotating"`, 1))
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return cfgPath, stateDir
}

type noNetwork struct{ t *testing.T }

func (n noNetwork) RoundTrip(r *http.Request) (*http.Response, error) {
	n.t.Errorf("unexpected request %s", r.URL.Path)
	return nil, http.ErrHandlerTimeout
}

func TestCLISelfRecoverCommandDryRunByDefault(t *testing.T) {
	cfgPath, stateDir := cliStuck(t, nil)
	before, _ := os.ReadFile(filepath.Join(stateDir, "credentials.json"))
	code, out := runCLI(t, AgentCLIConfig{ConfigPath: cfgPath, StateDir: stateDir,
		Command: "self-recover", Apply: true, RoundTripper: noNetwork{t}})
	if code != 0 || out != `{"state":"would_self_recover","code":"legacy_rotating","next_at":0,"mode":"dry_run"}` {
		t.Fatalf("self-recover = %d %s", code, out)
	}
	after, _ := os.ReadFile(filepath.Join(stateDir, "credentials.json"))
	if string(before) != string(after) {
		t.Fatal("dry run changed credentials")
	}
	// Plan mode without --apply.
	code, out = runCLI(t, AgentCLIConfig{ConfigPath: cfgPath, StateDir: stateDir, Command: "self-recover"})
	if code != 0 || !strings.Contains(out, `"state":"plan"`) {
		t.Fatalf("plan = %d %s", code, out)
	}
}

func TestCLISelfRecoveryConfigValidated(t *testing.T) {
	for _, bad := range []any{"yes", true, 1} {
		cfgPath, stateDir := cliStuck(t, nil)
		writeCLIConfig(t, filepath.Dir(cfgPath), map[string]any{"self_recovery": bad})
		if code, _ := runCLI(t, AgentCLIConfig{ConfigPath: cfgPath, StateDir: stateDir,
			Command: "self-recover", Apply: true, RoundTripper: noNetwork{t}}); code != 1 {
			t.Fatalf("self_recovery %v accepted", bad)
		}
	}
	// dry_run in the tick scheduler: decided, nothing sent (noNetwork).
	cfgPath, stateDir := cliStuck(t, map[string]any{"self_recovery": "dry_run"})
	if code, out := runCLI(t, AgentCLIConfig{ConfigPath: cfgPath, StateDir: stateDir,
		Command: "tick", Apply: true, RoundTripper: noNetwork{t}}); code != 0 {
		t.Fatalf("tick = %d %s", code, out)
	}
	if _, err := os.Stat(filepath.Join(stateDir, "self-recovery.json")); !os.IsNotExist(err) {
		t.Fatal("dry run wrote the state file")
	}
}

func TestStatusShowsSelfRecoveryOnlyWhenPresent(t *testing.T) {
	cfgPath, stateDir := cliStuck(t, nil)
	_, out := runCLI(t, AgentCLIConfig{ConfigPath: cfgPath, StateDir: stateDir, Command: "status"})
	if strings.Contains(out, "self_recovery") {
		t.Fatalf("status without state file = %s", out)
	}
	state := `{"version":1,"jkt":"x","attempts":2,"next_at":2000000600,"halted":true,"last":"device_revoked"}`
	if err := os.WriteFile(filepath.Join(stateDir, "self-recovery.json"), []byte(state), 0o600); err != nil {
		t.Fatal(err)
	}
	_, out = runCLI(t, AgentCLIConfig{ConfigPath: cfgPath, StateDir: stateDir, Command: "status"})
	var status map[string]any
	if err := json.Unmarshal([]byte(out), &status); err != nil {
		t.Fatal(err)
	}
	sr, _ := status["self_recovery"].(map[string]any)
	if status["next_action"] != "run_recover" || sr["halted"] != true || sr["last"] != "device_revoked" {
		t.Fatalf("status = %s", out)
	}
}
