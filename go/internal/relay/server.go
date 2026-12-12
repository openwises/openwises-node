package relay

import (
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/websocket"
)

type Config struct {
	RelayID            string
	Verifier           Verifier
	MaxIdleLegsPerNode int           // default 4
	MaxNodes           int           // default 500
	MaxSessions        int           // concurrent spliced sessions; default 200
	SessionBytesPerSec int64         // per direction per session; 0 = no limit
	PerIPPerMinute     int           // client requests per source address (abuse protection only); default 60
	OpenWait           time.Duration // wait for an idle leg; default 3 s
	PingEvery          time.Duration // idle leg check; default 25 s
	// DrainFile: while this file exists the relay takes no new sessions and
	// reports unhealthy (clients stop choosing it); parked legs stay. Set by
	// an operator or a watchdog (e.g. when the host's main service slows down).
	DrainFile string
	// Version (git revision) and CertFile (for the expiry in stats).
	Version  string
	CertFile string
	Logf     func(format string, args ...any)
	Now      func() time.Time
}

func (c *Config) defaults() {
	if c.MaxIdleLegsPerNode <= 0 {
		c.MaxIdleLegsPerNode = 4
	}
	if c.MaxNodes <= 0 {
		c.MaxNodes = 500
	}
	if c.MaxSessions <= 0 {
		c.MaxSessions = 200
	}
	if c.PerIPPerMinute <= 0 {
		c.PerIPPerMinute = 60
	}
	if c.OpenWait <= 0 {
		c.OpenWait = 3 * time.Second
	}
	if c.PingEvery <= 0 {
		c.PingEvery = 25 * time.Second
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	if c.Logf == nil {
		c.Logf = func(string, ...any) {}
	}
}

type leg struct {
	ws   *websocket.Conn
	done chan struct{}
	once sync.Once
}

func (l *leg) end() { l.once.Do(func() { close(l.done) }) }

type Server struct {
	cfg      Config
	mu       sync.Mutex
	idle     map[string][]*leg
	sessions int
	ips      map[string]*window
	pingID   int64
	st       stats
}

type window struct {
	start time.Time
	n     int
}

func New(cfg Config) *Server {
	cfg.defaults()
	s := &Server{cfg: cfg, idle: map[string][]*leg{}, ips: map[string]*window{}}
	s.st.started = time.Now()
	s.st.event("start", cfg.Version)
	go s.keepalive()
	go s.status()
	return s
}

// Draining: the drain file exists.
func (s *Server) Draining() bool {
	if s.st.drainMem.Load() {
		return true
	}
	if s.cfg.DrainFile == "" {
		return false
	}
	_, err := os.Stat(s.cfg.DrainFile)
	return err == nil
}

// Stats: sessions in use, nodes with parked legs, parked legs.
func (s *Server) Stats() (sessions, nodes, legs int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, l := range s.idle {
		legs += len(l)
	}
	return s.sessions, len(s.idle), legs
}

// status logs one line a minute, and a warning near the session cap.
func (s *Server) status() {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for range t.C {
		ses, nodes, legs := s.Stats()
		level := "info"
		if ses*10 >= s.cfg.MaxSessions*8 {
			level = "WARN near session cap"
		}
		s.cfg.Logf("ow-relay status: %s sessions=%d/%d nodes=%d legs=%d draining=%v", level, ses, s.cfg.MaxSessions, nodes, legs, s.Draining())
	}
}

func (s *Server) Handler() http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("/leg", s.handleLeg)
	m.HandleFunc("/c", s.handleClient)
	m.HandleFunc("/healthz", s.handleHealth)
	m.HandleFunc("/admin/stats", s.handleAdminStats)
	m.HandleFunc("/admin/drain", s.handleAdminDrain)
	return m
}

// IdleLegs (tests, status).
func (s *Server) IdleLegs(node string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.idle[node])
}

func wsServer(h func(*websocket.Conn)) websocket.Server {
	// No Origin check: clients are apps, and access is the node's link check.
	return websocket.Server{Handshake: func(*websocket.Config, *http.Request) error { return nil }, Handler: h}
}

func (s *Server) handleLeg(w http.ResponseWriter, r *http.Request) {
	node := r.URL.Query().Get("node")
	if !ValidNode(node) || VerifyTicket(s.cfg.Verifier, r.URL.Query().Get("ticket"), node, s.cfg.RelayID, s.cfg.Now()) != nil {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	s.mu.Lock()
	full := len(s.idle[node]) >= s.cfg.MaxIdleLegsPerNode || (len(s.idle[node]) == 0 && len(s.idle) >= s.cfg.MaxNodes)
	s.mu.Unlock()
	if full {
		http.Error(w, "too many legs", http.StatusTooManyRequests)
		return
	}
	wsServer(func(ws *websocket.Conn) {
		l := &leg{ws: ws, done: make(chan struct{})}
		s.mu.Lock()
		s.idle[node] = append(s.idle[node], l)
		s.mu.Unlock()
		<-l.done // the connection lives until it is spliced and finished, or dies
		s.remove(node, l)
	}).ServeHTTP(w, r)
}

func (s *Server) remove(node string, l *leg) {
	s.mu.Lock()
	defer s.mu.Unlock()
	legs := s.idle[node]
	for i, x := range legs {
		if x == l {
			s.idle[node] = append(legs[:i], legs[i+1:]...)
			break
		}
	}
	if len(s.idle[node]) == 0 {
		delete(s.idle, node)
	}
}

// take removes an idle leg of node (waiting up to OpenWait).
func (s *Server) take(node string) *leg {
	deadline := s.cfg.Now().Add(s.cfg.OpenWait)
	for {
		s.mu.Lock()
		if legs := s.idle[node]; len(legs) > 0 {
			l := legs[len(legs)-1]
			s.idle[node] = legs[:len(legs)-1]
			if len(s.idle[node]) == 0 {
				delete(s.idle, node)
			}
			s.mu.Unlock()
			return l
		}
		s.mu.Unlock()
		if !s.cfg.Now().Before(deadline) {
			return nil
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func (s *Server) put(node string, l *leg) {
	s.mu.Lock()
	s.idle[node] = append(s.idle[node], l)
	s.mu.Unlock()
}

// ping does one ping/pong on a leg the caller holds; returns the round trip.
func (s *Server) ping(l *leg) (time.Duration, bool) {
	s.mu.Lock()
	s.pingID++
	id := s.pingID
	s.mu.Unlock()
	t0 := time.Now()
	_ = l.ws.SetDeadline(time.Now().Add(5 * time.Second))
	defer l.ws.SetDeadline(time.Time{})
	if websocket.JSON.Send(l.ws, Ctrl{T: "ping", ID: id}) != nil {
		return 0, false
	}
	var c Ctrl
	if websocket.JSON.Receive(l.ws, &c) != nil || c.T != "pong" || c.ID != id {
		return 0, false
	}
	return time.Since(t0), true
}

func (s *Server) keepalive() {
	t := time.NewTicker(s.cfg.PingEvery)
	defer t.Stop()
	for range t.C {
		// One leg at a time: the rest stay available to clients meanwhile.
		s.mu.Lock()
		type nl struct {
			node string
			l    *leg
		}
		var all []nl
		for n, legs := range s.idle {
			for _, l := range legs {
				all = append(all, nl{n, l})
			}
		}
		s.mu.Unlock()
		for _, x := range all {
			if !s.takeExact(x.node, x.l) {
				continue // a client took it meanwhile
			}
			if d, ok := s.ping(x.l); ok {
				s.put(x.node, x.l)
			} else {
				s.cfg.Logf("ow-relay leg dropped: node=%s reason=ping_failed after=%dms", short(x.node), d.Milliseconds())
				s.st.event("leg_dropped", "node "+short(x.node)+" ping failed")
				x.l.ws.Close()
				x.l.end()
			}
		}
	}
}

// takeExact removes l from node's idle legs if it is still there.
func (s *Server) takeExact(node string, l *leg) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	legs := s.idle[node]
	for i, x := range legs {
		if x == l {
			s.idle[node] = append(legs[:i], legs[i+1:]...)
			if len(s.idle[node]) == 0 {
				delete(s.idle, node)
			}
			return true
		}
	}
	return false
}

func clientIP(r *http.Request) string {
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return h
}

// allow: per-source request budget (abuse protection only).
func (s *Server) allow(r *http.Request) bool {
	ip := clientIP(r)
	now := s.cfg.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	w := s.ips[ip]
	if w == nil || now.Sub(w.start) >= time.Minute {
		if len(s.ips) > 10000 {
			s.ips = map[string]*window{}
		}
		w = &window{start: now}
		s.ips[ip] = w
	}
	w.n++
	return w.n <= s.cfg.PerIPPerMinute
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	node := r.URL.Query().Get("node")
	if !s.allow(r) {
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = io.WriteString(w, `{"ok":false}`)
		return
	}
	if s.Draining() {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = io.WriteString(w, `{"ok":false,"draining":true}`)
		return
	}
	if node == "" { // the relay itself
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "relay": s.cfg.RelayID})
		return
	}
	if !ValidNode(node) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"ok":false}`)
		return
	}
	l := s.take(node)
	if l == nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = io.WriteString(w, `{"ok":false}`)
		return
	}
	d, ok := s.ping(l)
	if !ok {
		l.ws.Close()
		l.end()
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = io.WriteString(w, `{"ok":false}`)
		return
	}
	s.put(node, l)
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "relay": s.cfg.RelayID, "node_ms": d.Milliseconds()})
}

func (s *Server) handleClient(w http.ResponseWriter, r *http.Request) {
	node := r.URL.Query().Get("node")
	q, okq := LinkQuery(r.URL.Query())
	if !ValidNode(node) || !okq {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if !s.allow(r) {
		http.Error(w, "slow down", http.StatusTooManyRequests)
		return
	}
	if s.Draining() {
		http.Error(w, "draining", http.StatusServiceUnavailable)
		return
	}
	s.mu.Lock()
	if s.sessions >= s.cfg.MaxSessions {
		s.mu.Unlock()
		http.Error(w, "busy", http.StatusServiceUnavailable)
		return
	}
	s.sessions++
	s.mu.Unlock()
	// The drain check runs after the count drops (a later defer would run
	// before this one and could still see the ending session).
	defer func() { s.mu.Lock(); s.sessions--; s.mu.Unlock(); s.checkDrainEmpty() }()

	// The node checks the link (signature, seat, nonce) before anything is
	// upgraded. A leg that died since its last ping is skipped (up to 3).
	var l *leg
	var c Ctrl
	for try := 0; try < 3; try++ {
		l = s.take(node)
		if l == nil {
			break
		}
		_ = l.ws.SetDeadline(time.Now().Add(10 * time.Second))
		c = Ctrl{}
		if websocket.JSON.Send(l.ws, Ctrl{T: "open", Q: q}) == nil && websocket.JSON.Receive(l.ws, &c) == nil {
			break
		}
		s.cfg.Logf("ow-relay leg dropped: node=%s reason=open_failed", short(node))
		s.st.event("open_failed", "node "+short(node))
		l.ws.Close()
		l.end()
		l = nil
	}
	if l == nil {
		http.Error(w, "node not connected", http.StatusServiceUnavailable)
		return
	}
	defer l.end()
	defer l.ws.Close()
	_ = l.ws.SetDeadline(time.Time{})
	if c.T != "opened" {
		st := c.Status
		if st < 400 || st > 599 {
			st = http.StatusForbidden
		}
		http.Error(w, http.StatusText(st), st)
		return
	}
	s.st.sessionStart(node)
	defer s.st.sessionEnd(node)
	wsServer(func(cws *websocket.Conn) {
		cws.PayloadType = websocket.BinaryFrame
		l.ws.PayloadType = websocket.BinaryFrame
		splice(cws, l.ws, s.cfg.SessionBytesPerSec, &s.st.bytesIn, &s.st.bytesOut)
	}).ServeHTTP(w, r)
}

// splice copies both ways until either side ends.
func splice(a, b *websocket.Conn, bps int64, in, out *atomic.Int64) {
	done := make(chan struct{}, 2)
	cp := func(dst, src *websocket.Conn, count *atomic.Int64) {
		copyCounted(dst, src, bps, count)
		done <- struct{}{}
	}
	go cp(a, b, out) // node -> client
	go cp(b, a, in)  // client -> node
	<-done
	a.Close()
	b.Close()
}

// copyCounted copies src to dst (rate-limited when bps > 0) and adds every
// chunk to count as it is read, so the status shows a running session's
// traffic live instead of only when the session ends (2026-11-28).
func copyCounted(dst io.Writer, src io.Reader, bps int64, count *atomic.Int64) int64 {
	var r io.Reader = &counting{r: src, n: count}
	if bps > 0 {
		r = &limited{r: r, bps: bps, t0: time.Now()}
	}
	n, _ := io.Copy(dst, r)
	return n
}

// counting adds the bytes it reads to n.
type counting struct {
	r io.Reader
	n *atomic.Int64
}

func (c *counting) Read(p []byte) (int, error) {
	k, err := c.r.Read(p)
	if k > 0 {
		c.n.Add(int64(k))
	}
	return k, err
}

type limited struct {
	r   io.Reader
	bps int64
	n   int64
	t0  time.Time
}

func (l *limited) Read(p []byte) (int, error) {
	if int64(len(p)) > l.bps {
		p = p[:l.bps]
	}
	n, err := l.r.Read(p)
	l.n += int64(n)
	want := time.Duration(float64(l.n) / float64(l.bps) * float64(time.Second))
	if d := want - time.Since(l.t0); d > 0 {
		time.Sleep(d)
	}
	return n, err
}

// short: the first 8 characters of a node id (logs only).
func short(id string) string {
	if len(id) > 8 {
		return id[:8]
	}
	return id
}
