//go:build linux

package termholder

import (
	"encoding/binary"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sync"
	"syscall"
	"time"
)

// Defaults (Options overrides them in tests).
const (
	DefaultBuffer = 2 << 20
	DefaultIdle   = 30 * time.Minute // detached this long: the terminal ends
	DefaultLinger = 60 * time.Second // after the program exited: time to read the exit
	MaxHolders    = 16               // per seat user
)

var tabRe = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)

// ValidTab: tab ids are what Desktop uses (uuid-like).
func ValidTab(tab string) bool { return tabRe.MatchString(tab) }

// Dir is the tab's owner-only folder: ~/.openwises/term/<tab>/ (socket "sock").
func Dir(home, tab string) string { return filepath.Join(home, ".openwises", "term", tab) }

type Options struct {
	Buffer       int
	Idle, Linger time.Duration
	Cols, Rows   uint16
}

func (o *Options) defaults() {
	if o.Buffer <= 0 {
		o.Buffer = DefaultBuffer
	}
	if o.Idle <= 0 {
		o.Idle = DefaultIdle
	}
	if o.Linger <= 0 {
		o.Linger = DefaultLinger
	}
}

type holder struct {
	mu       sync.Mutex
	ring     *Ring
	pty      *os.File
	cmd      *exec.Cmd
	client   net.Conn
	cwmu     sync.Mutex // serialises writes to the current client
	applied  uint64     // last input sequence written to the PTY
	exited   bool
	code     int32
	detached time.Time
	done     chan struct{}
}

// Serve runs argv on a PTY and serves clients on dir/sock until the program
// exited (plus Linger), the tab was closed, or no client was attached for Idle.
func Serve(dir string, argv []string, o Options) error {
	o.defaults()
	if len(argv) == 0 {
		return errors.New("termholder: no command")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	_ = os.Chmod(dir, 0o700)
	sock := filepath.Join(dir, "sock")
	_ = os.Remove(sock)
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: sock, Net: "unix"})
	if err != nil {
		return err
	}
	_ = os.Chmod(sock, 0o600)
	ln.SetUnlinkOnClose(true)
	defer ln.Close()

	cmd := exec.Command(argv[0], argv[1:]...)
	m, err := startPTY(cmd, o.Cols, o.Rows)
	if err != nil {
		return err
	}
	h := &holder{ring: NewRing(o.Buffer), pty: m, cmd: cmd, detached: time.Now(), done: make(chan struct{})}

	go h.readPTY()
	go h.wait(o.Linger)
	go h.watchIdle(o.Idle)
	go func() { <-h.done; ln.Close() }()

	for {
		c, err := ln.AcceptUnix()
		if err != nil {
			select {
			case <-h.done:
				h.kill()
				return nil
			default:
				return err
			}
		}
		if !peerIsMe(c) {
			c.Close()
			continue
		}
		go h.serveClient(c)
	}
}

func (h *holder) finish() {
	select {
	case <-h.done:
	default:
		close(h.done)
	}
}

func (h *holder) kill() {
	if h.cmd.Process != nil {
		// The whole session of the program (it is a session leader).
		_ = syscall.Kill(-h.cmd.Process.Pid, syscall.SIGHUP)
		time.AfterFunc(2*time.Second, func() { _ = syscall.Kill(-h.cmd.Process.Pid, syscall.SIGKILL) })
	}
}

func (h *holder) readPTY() {
	buf := make([]byte, 32<<10)
	for {
		n, err := h.pty.Read(buf)
		if n > 0 {
			h.mu.Lock()
			seq := h.ring.Total()
			h.ring.Write(buf[:n])
			c := h.client
			h.mu.Unlock()
			if c != nil {
				h.send(c, FOut, append(U64(seq), buf[:n]...))
			}
		}
		if err != nil {
			return
		}
	}
}

func (h *holder) wait(linger time.Duration) {
	err := h.cmd.Wait()
	code := int32(0)
	if err != nil {
		code = -1
		var ee *exec.ExitError
		if errors.As(err, &ee) && ee.ExitCode() >= 0 {
			code = int32(ee.ExitCode())
		}
	}
	time.Sleep(100 * time.Millisecond) // let the last output drain
	h.mu.Lock()
	h.exited, h.code = true, code
	c := h.client
	h.mu.Unlock()
	if c != nil {
		h.send(c, FExit, exitPayload(code))
	}
	time.AfterFunc(linger, h.finish)
}

func exitPayload(code int32) []byte {
	b := make([]byte, 4)
	binary.BigEndian.PutUint32(b, uint32(code))
	return b
}

func (h *holder) watchIdle(idle time.Duration) {
	t := time.NewTicker(idle / 10)
	defer t.Stop()
	for {
		select {
		case <-h.done:
			return
		case <-t.C:
			h.mu.Lock()
			gone := h.client == nil && time.Since(h.detached) >= idle
			h.mu.Unlock()
			if gone {
				h.kill()
				h.finish()
				return
			}
		}
	}
}

func (h *holder) send(c net.Conn, t byte, p []byte) {
	h.cwmu.Lock()
	defer h.cwmu.Unlock()
	_ = c.SetWriteDeadline(time.Now().Add(30 * time.Second))
	if WriteFrame(c, t, p) != nil {
		c.Close()
	}
}

// serveClient: Hello, then Welcome + backlog, then live; a newer client takes over.
func (h *holder) serveClient(c net.Conn) {
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
	t, p, err := ReadFrame(c)
	if err != nil || t != FHello || len(p) != 8 {
		c.Close()
		return
	}
	_ = c.SetReadDeadline(time.Time{})
	from := binary.BigEndian.Uint64(p)

	h.mu.Lock()
	old := h.client
	h.client = c
	backlog, start, gap := h.ring.From(from)
	applied, exited, code := h.applied, h.exited, h.code
	// Welcome and backlog go out before any live output (still under mu).
	w := make([]byte, 17)
	copy(w, U64(start))
	copy(w[8:], U64(applied))
	if gap {
		w[16] = 1
	}
	h.send(c, FWelcome, w)
	for off := 0; off < len(backlog); off += 32 << 10 {
		end := min(off+(32<<10), len(backlog))
		h.send(c, FOut, append(U64(start+uint64(off)), backlog[off:end]...))
	}
	if exited {
		h.send(c, FExit, exitPayload(code))
	}
	h.mu.Unlock()
	if old != nil {
		old.Close() // the previous route: dropped after the new one is live
	}

	defer func() {
		h.mu.Lock()
		if h.client == c {
			h.client = nil
			h.detached = time.Now()
		}
		h.mu.Unlock()
		c.Close()
	}()
	for {
		t, p, err := ReadFrame(c)
		if err != nil {
			return
		}
		switch t {
		case FData:
			if len(p) < 8 {
				return
			}
			seq := binary.BigEndian.Uint64(p)
			h.mu.Lock()
			if h.client != c { // taken over: this route is stale
				h.mu.Unlock()
				return
			}
			fresh := seq > h.applied
			if fresh {
				h.applied = seq
			}
			h.mu.Unlock()
			if fresh && len(p) > 8 {
				if _, err := h.pty.Write(p[8:]); err != nil {
					return
				}
			}
		case FResize:
			if len(p) == 4 {
				_ = setSize(h.pty, binary.BigEndian.Uint16(p), binary.BigEndian.Uint16(p[2:]))
			}
		case FClose:
			h.kill()
			return
		}
	}
}

// Live lists the tabs under home that have a holder answering on its socket.
func Live(home string) []string {
	ents, _ := os.ReadDir(filepath.Join(home, ".openwises", "term"))
	var out []string
	for _, e := range ents {
		if !e.IsDir() || !ValidTab(e.Name()) {
			continue
		}
		c, err := net.DialTimeout("unix", filepath.Join(Dir(home, e.Name()), "sock"), 300*time.Millisecond)
		if err == nil {
			c.Close()
			out = append(out, e.Name())
		}
	}
	return out
}
