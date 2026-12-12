package connectivity

import (
	"strings"
	"testing"
	"time"
)

// AccessGrace bridges the agent access-token refresh gap: a lapsed token
// still yields a proof inside the window, never after it, and 0 keeps the
// original exact-expiry gate.
func TestInstanceProofAccessGrace(t *testing.T) {
	hostname := "nxx" + strings.Repeat("a", 32) + ".example.invalid"
	creds := newTestCreds(t)
	setProofReady(t, creds, hostname)
	setRecord(t, creds, func(rec *Record) { rec.Set("access_expires_at", int64(2000000000000)) })
	req := ProofRequest{Method: "GET", Path: InstanceProofPath, Host: hostname,
		QueryString: "challenge=" + strings.Repeat("c", 32) + "&generation=1"}
	for _, c := range []struct {
		grace time.Duration
		now   int64
		want  int
	}{
		{0, 1999999999, 200},
		{0, 2000000000, 404},
		{15 * time.Minute, 2000000000, 200},
		{15 * time.Minute, 2000000000 + 899, 200},
		{15 * time.Minute, 2000000000 + 900, 404},
	} {
		now := c.now
		p := &InstanceProof{Credentials: creds, Enabled: true, AccessGrace: c.grace,
			WallClock: func() int64 { return now }, MonoClock: func() float64 { return 1000.0 }}
		if got := p.Handle(req); got.Status != c.want {
			t.Fatalf("grace %v now %d: status %d want %d", c.grace, c.now, got.Status, c.want)
		}
	}
}

// LockWait: a proof request that meets the agent holding the credential
// lock waits for it instead of answering 404.
func TestInstanceProofLockWait(t *testing.T) {
	hostname := "nxx" + strings.Repeat("a", 32) + ".example.invalid"
	creds := newTestCreds(t)
	setProofReady(t, creds, hostname)
	req := ProofRequest{Method: "GET", Path: InstanceProofPath, Host: hostname,
		QueryString: "challenge=" + strings.Repeat("c", 32) + "&generation=1"}
	clock := func() int64 { return 2000000000 }
	for _, c := range []struct {
		wait time.Duration
		want int
	}{{0, 404}, {2 * time.Second, 200}} {
		held, release := make(chan struct{}), make(chan struct{})
		go creds.Locked(func() error { close(held); <-release; return nil })
		<-held
		go func() { time.Sleep(200 * time.Millisecond); close(release) }()
		p := &InstanceProof{Credentials: creds, Enabled: true, LockWait: c.wait, WallClock: clock, MonoClock: func() float64 { return 1000.0 }}
		if got := p.Handle(req); got.Status != c.want {
			t.Fatalf("wait %v: status %d want %d", c.wait, got.Status, c.want)
		}
		time.Sleep(250 * time.Millisecond)
	}
}
