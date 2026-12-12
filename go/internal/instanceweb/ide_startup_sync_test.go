package instanceweb

import (
	"context"
	"errors"
	"sync"
	"testing"
)

type pinHost struct {
	ideUnwiredHost
	mu    sync.Mutex
	pin   string
	calls []string
	fail  bool
}

func (h *pinHost) StartupPin() string { h.mu.Lock(); defer h.mu.Unlock(); return h.pin }
func (h *pinHost) ScheduleExtensionInstall(_ context.Context, uid int64, username string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.calls = append(h.calls, username)
	if h.fail {
		return errors.New("queue failed")
	}
	return nil
}
func (h *pinHost) n() int { h.mu.Lock(); defer h.mu.Unlock(); return len(h.calls) }

func TestStartupExtensionQueuedOnlyWhenPinChanges(t *testing.T) {
	a := publicOffersApp(t)
	h := &pinHost{pin: "aaa"}
	IdeSetHost(a, h)
	a.ensureStartupExtension(1, "alice", true)
	if h.n() != 1 {
		t.Fatalf("first start: %d calls", h.n())
	}
	for i := 0; i < 3; i++ {
		a.ensureStartupExtension(1, "alice", true)
	}
	if h.n() != 1 {
		t.Fatalf("unchanged pin queued again: %d", h.n())
	}
	h.pin = "bbb" // new release
	a.ensureStartupExtension(1, "alice", true)
	a.ensureStartupExtension(1, "alice", true)
	if h.n() != 2 {
		t.Fatalf("new pin: %d calls", h.n())
	}
	// another account has its own record
	a.ensureStartupExtension(2, "bob", true)
	if h.n() != 3 {
		t.Fatalf("second account: %d", h.n())
	}
}

func TestStartupExtensionRetriesAfterFailureAndSkipsWithoutPin(t *testing.T) {
	a := publicOffersApp(t)
	h := &pinHost{pin: "aaa", fail: true}
	IdeSetHost(a, h)
	a.ensureStartupExtension(1, "alice", true)
	h.fail = false
	a.ensureStartupExtension(1, "alice", true)
	a.ensureStartupExtension(1, "alice", true)
	if h.n() != 2 {
		t.Fatalf("failed queue must be retried once, then recorded: %d", h.n())
	}
	h2 := &pinHost{}
	IdeSetHost(a, h2)
	a.ensureStartupExtension(1, "alice", true)
	a.ensureStartupExtension(1, "BAD NAME", true)
	if h2.n() != 0 {
		t.Fatal("queued without a pin")
	}
	IdeSetHost(a, nil) // unwired host: no pin method, nothing happens
	a.ensureStartupExtension(1, "alice", true)
}

type pinHostStub struct{ IdeHost }

func (pinHostStub) StartupPin() string { return "pin" }

func TestStartupPinSurvivesWorkerWrapper(t *testing.T) {
	var h IdeHost = wireWorkerIdeHost{IdeHost: pinHostStub{}}
	p, ok := h.(startupPinner)
	if !ok || p.StartupPin() != "pin" {
		t.Fatal("ops-worker wrapper hides the startup pin")
	}
}
