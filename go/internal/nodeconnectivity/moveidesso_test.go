package connectivity

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The IDE sign-in address follows a node hostname move: the exact old
// value in a moderation proxy drop-in and in jobs.env is replaced, other
// lines are kept, and only active moderation proxy units restart.
func TestMoveIDESSO(t *testing.T) {
	_, _, _, runner, _ := connectorTestSetup(t)
	home := t.TempDir()
	dir := filepath.Join(home, ".config", "systemd", "user")
	envDir := filepath.Join(home, ".config", "openwises")
	for _, d := range []string{filepath.Join(dir, "openwises-modproxy-pilot.service.d"), envDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	hex := strings.Repeat("c", 32)
	oldHost, newHost := "nxx"+hex+".example.invalid", "ows"+hex+".example.invalid"
	write := func(p, c string) {
		if err := os.WriteFile(p, []byte(c), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(dir, "openwises-modproxy-pilot.service"), "[Service]\n")
	drop := filepath.Join(dir, "openwises-modproxy-pilot.service.d", "87-ide-sso.conf")
	write(drop, "[Service]\nEnvironment=\"OTHER=1\"\nEnvironment=\"MODPROXY_IDE_SSO_URL=https://"+oldHost+"\"\n")
	env := filepath.Join(envDir, "jobs.env")
	write(env, "OW_JOBS=/x\nMODPROXY_IDE_SSO_URL=https://"+oldHost+"\n")
	other := filepath.Join(dir, "openwises-modproxy-pilot.service.d", "88-other.conf")
	write(other, "[Service]\nEnvironment=\"MODPROXY_IDE_SSO_URL=https://elsewhere.example\"\n")
	s := NewWebOriginService(dir, "2026.1.1", "openwises-instance-web.service", strings.Repeat("0", 64), runner, true)
	write(filepath.Join(dir, "openwises-modproxy-spare.service"), "[Service]\n") // not active: no restart
	runner.active = map[string]bool{"openwises-modproxy-pilot.service": true}
	restarts := runner.restartCount()
	if err := s.moveIDESSO(oldHost, newHost, time.Now().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(drop); string(got) != "[Service]\nEnvironment=\"OTHER=1\"\nEnvironment=\"MODPROXY_IDE_SSO_URL=https://"+newHost+"\"\n" {
		t.Fatalf("drop-in %q", got)
	}
	if got, _ := os.ReadFile(env); string(got) != "OW_JOBS=/x\nMODPROXY_IDE_SSO_URL=https://"+newHost+"\n" {
		t.Fatalf("jobs.env %q", got)
	}
	if got, _ := os.ReadFile(other); !strings.Contains(string(got), "elsewhere.example") {
		t.Fatalf("other drop-in changed %q", got)
	}
	if st, _ := os.Stat(drop); st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", st.Mode())
	}
	if runner.restartCount() != restarts+1 {
		t.Fatalf("restarts %d, want %d", runner.restartCount(), restarts+1)
	}
	// nothing left to move: no restart
	if err := s.moveIDESSO(oldHost, newHost, time.Now().Add(time.Minute)); err != nil || runner.restartCount() != restarts+1 {
		t.Fatalf("second move: %v restarts %d", err, runner.restartCount())
	}
}
