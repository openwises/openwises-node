//go:build linux

package termholder

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRing(t *testing.T) {
	r := NewRing(8)
	r.Write([]byte("abc"))
	if d, s, g := r.From(0); string(d) != "abc" || s != 0 || g {
		t.Fatalf("got %q %d %v", d, s, g)
	}
	r.Write([]byte("defghij")) // total 10, keeps "cdefghij"
	if d, s, g := r.From(0); string(d) != "cdefghij" || s != 2 || !g {
		t.Fatalf("wrap: %q %d %v", d, s, g)
	}
	if d, s, g := r.From(7); string(d) != "hij" || s != 7 || g {
		t.Fatalf("from 7: %q %d %v", d, s, g)
	}
	r.Write([]byte("0123456789XY")) // larger than the buffer
	if d, s, _ := r.From(0); string(d) != "456789XY" || s != 14 || r.Total() != 22 {
		t.Fatalf("big write: %q %d %d", d, s, r.Total())
	}
	if d, s, g := r.From(99); d != nil || s != 22 || g {
		t.Fatalf("future: %q %d %v", d, s, g)
	}
}

func TestFrames(t *testing.T) {
	var b bytes.Buffer
	_ = WriteFrame(&b, FData, Data(5, []byte("hi")))
	ty, p, err := ReadFrame(&b)
	if err != nil || ty != FData || binary.BigEndian.Uint64(p) != 5 || string(p[8:]) != "hi" {
		t.Fatalf("roundtrip %c %q %v", ty, p, err)
	}
	if WriteFrame(&b, FData, make([]byte, MaxFrame+1)) == nil {
		t.Fatal("oversize frame accepted")
	}
	b.Reset()
	b.Write([]byte{FOut, 0xff, 0xff, 0xff, 0xff})
	if _, _, err := ReadFrame(&b); err == nil {
		t.Fatal("oversize length accepted")
	}
}

type client struct {
	c       net.Conn
	out     bytes.Buffer
	welcome []byte
	exit    *int32
	closed  bool
	started bool
	next    uint64
}

func dial(t *testing.T, dir string, from uint64) *client {
	t.Helper()
	var c net.Conn
	var err error
	for i := 0; i < 100; i++ {
		if c, err = net.Dial("unix", filepath.Join(dir, "sock")); err == nil {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteFrame(c, FHello, Hello(from)); err != nil {
		t.Fatal(err)
	}
	return &client{c: c, next: from, started: from > 0}
}

// pump reads frames until `want` shows up in the output (or the time is up).
func (cl *client) pump(want string, wait time.Duration) string {
	end := time.Now().Add(wait)
	for time.Now().Before(end) && (want == "" || !strings.Contains(cl.out.String(), want)) {
		_ = cl.c.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		ty, p, err := ReadFrame(cl.c)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			cl.closed = true
			break
		}
		switch ty {
		case FWelcome:
			cl.welcome = p
		case FOut:
			seq := binary.BigEndian.Uint64(p)
			if seq == cl.next || !cl.started {
				cl.started = true
				cl.out.Write(p[8:])
				cl.next = seq + uint64(len(p)-8)
			}
		case FExit:
			v := int32(binary.BigEndian.Uint32(p))
			cl.exit = &v
		}
	}
	return cl.out.String()
}

func serve(t *testing.T, argv []string, o Options) (string, chan error) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "tab")
	done := make(chan error, 1)
	go func() { done <- Serve(dir, argv, o) }()
	return dir, done
}

func TestReattachNeverReplaysInput(t *testing.T) {
	dir, done := serve(t, []string{"/bin/sh", "-c", "stty -echo; while IFS= read -r l; do echo got:$l; done"}, Options{Buffer: 4096, Idle: 5 * time.Second, Linger: 200 * time.Millisecond})
	a := dial(t, dir, 0)
	a.pump("", 300*time.Millisecond)
	if _, applied, _, err := ParseWelcome(a.welcome); err != nil || applied != 0 {
		t.Fatalf("welcome %v %d", err, applied)
	}
	_ = WriteFrame(a.c, FData, Data(1, []byte("one\n")))
	if !strings.Contains(a.pump("got:one", 3*time.Second), "got:one") {
		t.Fatalf("no echo: %q", a.out.String())
	}
	// A new route attaches from where the client got to; the old one is dropped.
	b := dial(t, dir, a.next)
	b.pump("", 300*time.Millisecond)
	start, applied, gap, _ := ParseWelcome(b.welcome)
	if applied != 1 || gap || start != a.next {
		t.Fatalf("welcome after reattach: start=%d applied=%d gap=%v", start, applied, gap)
	}
	a.pump("", 500*time.Millisecond)
	if !a.closed {
		t.Fatal("old route not dropped")
	}
	// The client re-sends what it is not sure about (seq 1) plus new input.
	_ = WriteFrame(b.c, FData, Data(1, []byte("one\n")))
	_ = WriteFrame(b.c, FData, Data(2, []byte("two\n")))
	got := b.pump("got:two", 3*time.Second)
	if !strings.Contains(got, "got:two") || strings.Contains(got, "got:one") {
		t.Fatalf("replayed or lost input: %q", got)
	}
	_ = WriteFrame(b.c, FClose, nil)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("holder did not end after close")
	}
	if _, err := os.Stat(filepath.Join(dir, "sock")); err == nil {
		t.Fatal("socket left behind")
	}
}

func TestBacklogAfterDropAndLostOutput(t *testing.T) {
	dir, done := serve(t, []string{"/bin/sh", "-c", "seq 1 3000; sleep 3"}, Options{Buffer: 1024, Idle: 5 * time.Second, Linger: 100 * time.Millisecond})
	time.Sleep(700 * time.Millisecond) // output while nobody is attached
	a := dial(t, dir, 0)
	out := a.pump("3000\r\n", 3*time.Second)
	start, _, gap, _ := ParseWelcome(a.welcome)
	if !gap || start == 0 || !strings.HasSuffix(out, "3000\r\n") || len(out) > 1024 {
		t.Fatalf("backlog: gap=%v start=%d len=%d tail=%q", gap, start, len(out), out[max(0, len(out)-10):])
	}
	// Re-attach from the end: nothing old is sent again.
	b := dial(t, dir, a.next)
	if got := b.pump("", 400*time.Millisecond); got != "" {
		t.Fatalf("resent old output: %q", got)
	}
	<-done
}

func TestExitCodeAndIdleEnd(t *testing.T) {
	dir, done := serve(t, []string{"/bin/sh", "-c", "echo bye; exit 7"}, Options{Idle: 5 * time.Second, Linger: 2 * time.Second})
	time.Sleep(400 * time.Millisecond)
	a := dial(t, dir, 0) // attaches after the exit: still gets output and code
	a.pump("", time.Second)
	if a.exit == nil || *a.exit != 7 || !strings.Contains(a.out.String(), "bye") {
		t.Fatalf("exit=%v out=%q", a.exit, a.out.String())
	}
	<-done

	start := time.Now()
	_, done2 := serve(t, []string{"/bin/sh", "-c", "sleep 60"}, Options{Idle: 500 * time.Millisecond, Linger: 100 * time.Millisecond})
	select {
	case <-done2:
		if time.Since(start) > 3*time.Second {
			t.Fatal("idle end too late")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("detached terminal never ended")
	}
}

func TestTabIDs(t *testing.T) {
	for _, ok := range []string{"a", "0f8c2d4e-1b2a-4c3d-9e8f-001122334455"} {
		if !ValidTab(ok) {
			t.Fatal(ok)
		}
	}
	for _, bad := range []string{"", "../x", "a/b", "a b", strings.Repeat("a", 65), "-oProxy=x;", "a;b"} {
		if ValidTab(bad) {
			t.Fatal(bad)
		}
	}
}

// Helper process: `Serve` started detached by Attach (as `ow-term serve` is).
func TestHelperServe(t *testing.T) {
	if os.Getenv("OW_TERM_HELPER") != "1" {
		t.Skip("helper")
	}
	_ = Serve(os.Getenv("OW_TERM_DIR"), []string{"/bin/sh", "-c", "stty -echo; while IFS= read -r l; do echo got:$l; done"}, Options{Idle: 3 * time.Second, Linger: 100 * time.Millisecond})
}

func TestAttachStartsHolderAndSplices(t *testing.T) {
	home := t.TempDir()
	tab := "0f8c2d4e-1b2a"
	t.Setenv("OW_TERM_HELPER", "1")
	t.Setenv("OW_TERM_DIR", Dir(home, tab))
	spawn := []string{os.Args[0], "-test.run=^TestHelperServe$"}
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	errc := make(chan error, 1)
	go func() { errc <- Attach(home, tab, spawn, inR, outW); outW.Close() }()
	_ = WriteFrame(inW, FHello, Hello(0))
	_ = WriteFrame(inW, FData, Data(1, []byte("via-attach\n")))
	var got bytes.Buffer
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) && !strings.Contains(got.String(), "got:via-attach") {
		ty, p, err := ReadFrame(outR)
		if err != nil {
			break
		}
		if ty == FOut {
			got.Write(p[8:])
		}
	}
	if !strings.Contains(got.String(), "got:via-attach") {
		t.Fatalf("attach: %q", got.String())
	}
	if live := Live(home); len(live) != 1 || live[0] != tab {
		t.Fatalf("live: %v", live)
	}
	_ = WriteFrame(inW, FClose, nil)
	inW.Close()
	<-errc
	end := time.Now().Add(6 * time.Second)
	for time.Now().Before(end) && len(Live(home)) > 0 {
		time.Sleep(100 * time.Millisecond)
	}
	if len(Live(home)) != 0 {
		t.Fatal("holder still running after close")
	}
	if Attach(home, "../x", spawn, inR, outW) == nil {
		t.Fatal("bad tab accepted")
	}
}
