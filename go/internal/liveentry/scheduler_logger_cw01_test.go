package liveentry

// Q19/CW01 (#22) wiring proof: the live hub assembly binds the
// ProviderScheduler to the same process logger (log.Printf) that the
// Registry already uses (R11). Reads the unexported logger field through
// reflection on the real BuildCustomerAssembly output; this test never
// calls SetLogger itself, so it fails if the entry is not wired.

import (
	"log"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"openwises/platform/internal/portal"
)

func cw01LoggerPtr(t *testing.T, v any, field string) uintptr {
	t.Helper()
	f := reflect.ValueOf(v).Elem().FieldByName(field)
	if !f.IsValid() || f.Kind() != reflect.Func {
		t.Errorf("CW01 gap: %T has no %s logger field", v, field)
		return 0
	}
	if f.IsNil() {
		return 0
	}
	return f.Pointer()
}

func TestCW01LiveAssemblyBindsSchedulerLogger(t *testing.T) {
	stateRoot := filepath.Join(t.TempDir(), "portal")
	if err := os.MkdirAll(stateRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	accounts, err := portal.Open(stateRoot, portal.PlaneCustomer, portal.CustomerOrigin)
	if err != nil {
		t.Fatal(err)
	}
	defer accounts.Close()
	asm, err := BuildCustomerAssembly(accounts, writeRuntime(t, nil), true, Options{HubEnabled: true})
	if err != nil {
		t.Fatal(err)
	}
	h := asm.Hub
	if h == nil || h.Scheduler == nil || h.Registry == nil {
		t.Fatal("hub/scheduler/registry missing")
	}
	want := reflect.ValueOf(log.Printf).Pointer()
	if got := cw01LoggerPtr(t, h.Registry, "logf"); got != want {
		t.Errorf("registry logger not log.Printf (R11 wiring changed)")
	}
	if got := cw01LoggerPtr(t, h.Scheduler, "logf"); got != want {
		t.Errorf("CW01: live scheduler logger not bound to log.Printf")
	}
	// Enable condition unchanged: no provider -> scheduler stays off.
	if h.Scheduler.Enabled {
		t.Error("scheduler enabled without provider/scope")
	}
}
