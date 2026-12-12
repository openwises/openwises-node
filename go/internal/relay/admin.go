package relay

// Admin API for the centre's relay page (-15s): stats and drain, authorised
// by a short centre-signed admin ticket (same key as leg tickets, its own
// scope). No secrets, no user data: node ids, counters and short events only.

import (
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// AdminTicket lets the centre call one admin scope on one relay until Exp.
type AdminTicket struct {
	Relay string `json:"relay"`
	Scope string `json:"scope"`
	Exp   int64  `json:"exp"`
}

const adminTicketTTL = 120 * time.Second

// VerifyAdmin checks an admin ticket for this relay and scope.
func VerifyAdmin(v Verifier, token, relayID, scope string, now time.Time) error {
	body, sig, ok := strings.Cut(token, ".")
	if !ok || v == nil {
		return ErrTicket
	}
	b, err1 := b64.DecodeString(body)
	s, err2 := b64.DecodeString(sig)
	if err1 != nil || err2 != nil || !v.verify(b, s) {
		return ErrTicket
	}
	var t AdminTicket
	if json.Unmarshal(b, &t) != nil || t.Relay != relayID || t.Scope != scope || t.Scope == "" {
		return ErrTicket
	}
	if t.Exp <= now.Unix() || t.Exp > now.Add(adminTicketTTL).Unix() {
		return ErrTicket
	}
	return nil
}

// SignAdminEd25519-style helper for tests and the centre (same format).
func SignAdmin(sign func([]byte) []byte, t AdminTicket) string {
	body, _ := json.Marshal(t)
	return b64.EncodeToString(body) + "." + b64.EncodeToString(sign(body))
}

// Event is one line of the recent-events list.
type Event struct {
	At     int64  `json:"at"`
	Kind   string `json:"kind"`
	Detail string `json:"detail,omitempty"`
}

type stats struct {
	mu        sync.Mutex
	started   time.Time
	events    []Event
	perNode   map[string]int // active sessions per node
	total     int64
	day       string
	today     int64
	bytesIn   atomic.Int64
	bytesOut  atomic.Int64
	drainMem  atomic.Bool
	drainNote atomic.Bool // drain_empty already reported
}

func (st *stats) event(kind, detail string) {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.events = append(st.events, Event{At: time.Now().Unix(), Kind: kind, Detail: detail})
	if len(st.events) > 100 {
		st.events = st.events[len(st.events)-100:]
	}
}

func (st *stats) sessionStart(node string) {
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.perNode == nil {
		st.perNode = map[string]int{}
	}
	st.perNode[node]++
	st.total++
	d := time.Now().UTC().Format("2006-01-02")
	if d != st.day {
		st.day, st.today = d, 0
	}
	st.today++
}

func (st *stats) sessionEnd(node string) {
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.perNode[node] <= 1 {
		delete(st.perNode, node)
	} else {
		st.perNode[node]--
	}
}

func (s *Server) admin(w http.ResponseWriter, r *http.Request, scope string) bool {
	tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "OW-Relay ")
	if !ok || VerifyAdmin(s.cfg.Verifier, strings.TrimSpace(tok), s.cfg.RelayID, scope, s.cfg.Now()) != nil {
		http.Error(w, "forbidden", http.StatusForbidden)
		return false
	}
	return true
}

func (s *Server) handleAdminStats(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet || !s.admin(w, r, "stats") {
		if r.Method != http.MethodGet {
			http.Error(w, "method", http.StatusMethodNotAllowed)
		}
		return
	}
	type nodeRow struct {
		Node   string `json:"node"`
		Idle   int    `json:"idle_legs"`
		Active int    `json:"active_sessions"`
	}
	s.mu.Lock()
	rows := map[string]*nodeRow{}
	for n, legs := range s.idle {
		rows[n] = &nodeRow{Node: n, Idle: len(legs)}
	}
	active := s.sessions
	s.mu.Unlock()
	st := &s.st
	st.mu.Lock()
	for n, c := range st.perNode {
		if rows[n] == nil {
			rows[n] = &nodeRow{Node: n}
		}
		rows[n].Active = c
	}
	today := st.today
	if st.day != time.Now().UTC().Format("2006-01-02") {
		today = 0
	}
	total, events := st.total, append([]Event(nil), st.events...)
	st.mu.Unlock()
	nodes := make([]nodeRow, 0, len(rows))
	for _, r := range rows {
		nodes = append(nodes, *r)
	}
	cpu, rss := procUsage()
	out := map[string]any{
		"relay": s.cfg.RelayID, "version": s.cfg.Version,
		"started_at": st.started.Unix(), "uptime_s": int64(time.Since(st.started).Seconds()),
		"draining": s.Draining(),
		"sessions": map[string]any{"active": active, "today": today, "total": total},
		"bytes":    map[string]any{"in": st.bytesIn.Load(), "out": st.bytesOut.Load()},
		"nodes":    nodes,
		"proc":     map[string]any{"cpu_seconds": cpu, "rss_bytes": rss, "goroutines": runtime.NumGoroutine(), "max_sessions": s.cfg.MaxSessions},
		"tls":      map[string]any{"not_after": certNotAfter(s.cfg.CertFile)},
		"events":   events,
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(out)
}

func (s *Server) handleAdminDrain(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method", http.StatusMethodNotAllowed)
		return
	}
	if !s.admin(w, r, "drain") {
		return
	}
	var body struct {
		On *bool `json:"on"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&body) != nil || body.On == nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	s.SetDrain(*body.On)
	s.mu.Lock()
	active := s.sessions
	s.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"draining": s.Draining(), "active": active})
}

// SetDrain turns drain on or off (memory + drain file, so it survives restarts).
func (s *Server) SetDrain(on bool) {
	if s.st.drainMem.Swap(on) == on {
		return
	}
	if s.cfg.DrainFile != "" {
		if on {
			_ = os.WriteFile(s.cfg.DrainFile, nil, 0o644)
		} else {
			_ = os.Remove(s.cfg.DrainFile)
		}
	}
	s.st.drainNote.Store(false)
	if on {
		s.st.event("drain_on", "")
	} else {
		s.st.event("drain_off", "")
	}
	s.checkDrainEmpty()
}

func (s *Server) checkDrainEmpty() {
	if !s.Draining() {
		return
	}
	s.mu.Lock()
	active := s.sessions
	s.mu.Unlock()
	if active == 0 && !s.st.drainNote.Swap(true) {
		s.st.event("drain_empty", "no active sessions")
		s.cfg.Logf("ow-relay drain: empty")
	}
}

// procUsage: CPU seconds and resident memory of this process (Linux /proc).
func procUsage() (float64, int64) {
	var cpu float64
	if b, err := os.ReadFile("/proc/self/stat"); err == nil {
		if i := strings.LastIndexByte(string(b), ')'); i > 0 {
			f := strings.Fields(string(b)[i+2:])
			if len(f) > 13 {
				u, _ := strconv.ParseFloat(f[11], 64)
				sy, _ := strconv.ParseFloat(f[12], 64)
				cpu = (u + sy) / 100
			}
		}
	}
	var rss int64
	if b, err := os.ReadFile("/proc/self/statm"); err == nil {
		if f := strings.Fields(string(b)); len(f) > 1 {
			p, _ := strconv.ParseInt(f[1], 10, 64)
			rss = p * int64(os.Getpagesize())
		}
	}
	return cpu, rss
}

// certNotAfter reads the first certificate's expiry (nil when unknown).
func certNotAfter(path string) any {
	if path == "" {
		return nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil
	}
	c, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return nil
	}
	return c.NotAfter.Unix()
}
