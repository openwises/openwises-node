package instanceweb

// market_stream.go (node 1.0.25, owner 2026-11-29): the workspace SSH
// channel over plain HTTPS, for networks that block WebSocket. Same
// one-time channel link, same checks (channelOpen) and the same audit as
// /market/channel; only the transport differs. HTTP/1.1, no upgrade:
//
//	POST   /market/stream/open?seat&act=channel&exp&n&sig
//	       -> 200 {"sid","keepalive":15,"idle":60,"up_max":65536,"down_buf":4194304}
//	GET    /market/stream/<sid>/down?from=<down data bytes received>
//	       -> chunked frames [type u8][len u32 BE][payload]: 1 data,
//	          0 keepalive (every 15 s idle), 2 end. A new down replaces the
//	          old one; data from "from" is replayed (416 = no longer held).
//	POST   /market/stream/<sid>/up?seq=N[&ack=<offset>]  raw body <= 64 KiB
//	       -> 204; applied in seq order, up to 16 early ones held (409
//	          beyond), duplicates ignored. ?ack alone (no seq, empty body)
//	          only releases down data the client has.
//	DELETE /market/stream/<sid> -> 204
//
// 404 unknown sid, 410 closed. The sid is the capability: 256 random bits,
// never logged. A sid with no down reader and no up for 60 s is closed. The
// node holds at most 4 MiB of unreleased down data and stops reading sshd
// while that is full, so a dropped down stream loses nothing. No content
// is logged.

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"io"
	"net"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

const (
	MarketStreamPrefix = "/market/stream/"
	streamKeepalive    = 15 * time.Second
	streamIdle         = 60 * time.Second
	streamUpMax        = 64 << 10
	streamDownBuf      = 4 << 20
	streamEarlyMax     = 16
	streamPerSeat      = 8
	streamTotal        = 256
	streamTombstone    = 10 * time.Minute

	streamFrameKeepalive = 0
	streamFrameData      = 1
	streamFrameEnd       = 2
)

func init() {
	registerRoutes(
		route{methods("POST"), exact(MarketStreamPrefix + "open"), (*App).handleStreamOpen},
		route{methods("GET"), pattern(MarketStreamPrefix + "{sid}/down"), (*App).handleStreamDown},
		route{methods("POST"), pattern(MarketStreamPrefix + "{sid}/up"), (*App).handleStreamUp},
		route{methods("DELETE"), pattern(MarketStreamPrefix + "{sid}"), (*App).handleStreamClose},
	)
}

type streamSess struct {
	seat    string
	backend net.Conn

	mu      sync.Mutex
	changed chan struct{} // closed and replaced on every state change
	buf     []byte        // down data [base, base+len(buf)) not yet released
	base    int64
	eof     bool // sshd side ended (after buf drains: end)
	closed  bool
	gen     int // current down reader
	readers int
	last    time.Time
	nextUp  int64
	early   map[int64][]byte

	wmu sync.Mutex // serialises writes to sshd
}

type streamRegistry struct {
	mu   sync.Mutex
	live map[string]*streamSess
	gone map[string]time.Time
	skew atomic.Int64 // tests only: added to the clock
}

var streams = &streamRegistry{live: map[string]*streamSess{}, gone: map[string]time.Time{}}

func (g *streamRegistry) clock() time.Time { return time.Now().Add(time.Duration(g.skew.Load())) }

func (s *streamSess) signal() {
	close(s.changed)
	s.changed = make(chan struct{})
}

// lookup: the session, or 404 / 410.
func (g *streamRegistry) lookup(sid string) (*streamSess, int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if s := g.live[sid]; s != nil {
		return s, 0
	}
	if _, ok := g.gone[sid]; ok {
		return nil, http.StatusGone
	}
	return nil, http.StatusNotFound
}

func (g *streamRegistry) close(sid string, s *streamSess) {
	g.mu.Lock()
	if g.live[sid] == s {
		delete(g.live, sid)
		g.gone[sid] = g.clock()
	}
	now := g.clock()
	for k, t := range g.gone {
		if now.Sub(t) > streamTombstone {
			delete(g.gone, k)
		}
	}
	g.mu.Unlock()
	s.mu.Lock()
	if !s.closed {
		s.closed = true
		s.signal()
	}
	s.mu.Unlock()
	s.backend.Close()
}

func (a *App) handleStreamOpen(w http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
	ctx := r.Context()
	q := r.URL.Query()
	deny := func(code int, reason string) (*response, error) {
		seat := q.Get("seat")
		if len(seat) > 16 {
			seat = seat[:16]
		}
		ua := r.UserAgent()
		if len(ua) > 120 {
			ua = ua[:120]
		}
		a.logf("instance: market stream refused seat=%q reason=%s status=%d ip=%s ua=%q", seat, reason, code, clientIP(r), ua)
		return textResponse(code, http.StatusText(code)), nil
	}
	// the seat cap is checked before the link is used up
	streams.mu.Lock()
	n, total := 0, len(streams.live)
	for _, s := range streams.live {
		if s.seat == q.Get("seat") {
			n++
		}
	}
	streams.mu.Unlock()
	if n >= streamPerSeat || total >= streamTotal {
		return deny(http.StatusTooManyRequests, "too_many_streams")
	}
	backend, code, reason, link, err := a.channelOpen(ctx, q.Get)
	if err != nil {
		return nil, err
	}
	if backend == nil {
		return deny(code, reason)
	}
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		backend.Close()
		return nil, err
	}
	sid := hex.EncodeToString(b[:])
	s := &streamSess{seat: link.seat, backend: backend, changed: make(chan struct{}), last: streams.clock(), early: map[int64][]byte{}}
	streams.mu.Lock()
	streams.live[sid] = s
	streams.mu.Unlock()
	_ = a.audit(ctx, nil, "market:"+link.seat, "market.channel_opened", link.seat, "workspace SSH channel opened through the node origin (HTTPS stream)")
	go s.pump(sid)
	go s.reap(sid)
	resp := jsonResponse(200, map[string]any{"sid": sid, "keepalive": int(streamKeepalive / time.Second), "idle": int(streamIdle / time.Second),
		"up_max": streamUpMax, "down_buf": streamDownBuf})
	resp.header.Set("Cache-Control", "no-store")
	return resp, nil
}

// pump reads sshd into the down buffer, waiting while it is full.
func (s *streamSess) pump(sid string) {
	tmp := make([]byte, 32<<10)
	for {
		s.mu.Lock()
		for len(s.buf) >= streamDownBuf && !s.closed {
			ch := s.changed
			s.mu.Unlock()
			<-ch
			s.mu.Lock()
		}
		closed := s.closed
		s.mu.Unlock()
		if closed {
			return
		}
		n, err := s.backend.Read(tmp)
		s.mu.Lock()
		if n > 0 {
			s.buf = append(s.buf, tmp[:n]...)
		}
		if err != nil {
			s.eof = true
		}
		s.signal()
		s.mu.Unlock()
		if err != nil {
			return
		}
	}
}

// reap closes the session after the idle time with no reader and no up.
func (s *streamSess) reap(sid string) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for range t.C {
		s.mu.Lock()
		closed := s.closed
		idle := s.readers == 0 && streams.clock().Sub(s.last) > streamIdle
		// the sshd side ended and everything was delivered: done
		done := s.eof && len(s.buf) == 0 && s.readers == 0
		s.mu.Unlock()
		if closed {
			return
		}
		if idle || done {
			streams.close(sid, s)
			return
		}
	}
}

// release drops down data below off (the client has it).
func (s *streamSess) release(off int64) bool {
	if off < s.base || off > s.base+int64(len(s.buf)) {
		return false
	}
	if k := int(off - s.base); k > 0 {
		s.buf = append([]byte(nil), s.buf[k:]...)
		s.base = off
		s.signal()
	}
	return true
}

func streamFrame(typ byte, p []byte) []byte {
	f := make([]byte, 5+len(p))
	f[0] = typ
	binary.BigEndian.PutUint32(f[1:5], uint32(len(p)))
	copy(f[5:], p)
	return f
}

func (a *App) handleStreamDown(w http.ResponseWriter, r *http.Request, p map[string]string) (*response, error) {
	sid := p["sid"]
	s, code := streams.lookup(sid)
	if s == nil {
		return textResponse(code, http.StatusText(code)), nil
	}
	from, err := strconv.ParseInt(r.URL.Query().Get("from"), 10, 64)
	if r.URL.Query().Get("from") == "" {
		from, err = 0, nil
	}
	s.mu.Lock()
	if err != nil || s.closed || !s.release(from) {
		closed := s.closed
		s.mu.Unlock()
		if closed {
			return textResponse(http.StatusGone, http.StatusText(http.StatusGone)), nil
		}
		return textResponse(http.StatusRequestedRangeNotSatisfiable, http.StatusText(http.StatusRequestedRangeNotSatisfiable)), nil
	}
	s.gen++
	gen := s.gen
	s.readers++
	s.last = streams.clock()
	s.signal() // ends an older reader
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.readers--
		s.last = streams.clock()
		s.mu.Unlock()
	}()
	rc := http.NewResponseController(w)
	h := w.Header()
	h.Set("Content-Type", "application/octet-stream")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Accel-Buffering", "no")
	h.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_ = rc.Flush()
	pos := from
	write := func(f []byte) bool {
		_ = rc.SetWriteDeadline(time.Now().Add(streamIdle))
		if _, err := w.Write(f); err != nil {
			return false
		}
		return rc.Flush() == nil
	}
	ka := time.NewTimer(streamKeepalive)
	defer ka.Stop()
	for {
		s.mu.Lock()
		if s.gen != gen {
			s.mu.Unlock()
			return nil, nil // replaced: end without an end frame
		}
		if pos < s.base { // released past us by an ack
			pos = s.base
		}
		var chunk []byte
		if k := int(pos - s.base); k < len(s.buf) {
			end := len(s.buf)
			if end-k > 32<<10 {
				end = k + 32<<10
			}
			chunk = append([]byte(nil), s.buf[k:end]...)
		}
		ended := chunk == nil && (s.closed || s.eof)
		ch := s.changed
		s.mu.Unlock()
		switch {
		case chunk != nil:
			if !write(streamFrame(streamFrameData, chunk)) {
				return nil, nil
			}
			pos += int64(len(chunk))
			ka.Reset(streamKeepalive)
			continue
		case ended:
			_ = write(streamFrame(streamFrameEnd, nil))
			return nil, nil
		}
		select {
		case <-ch:
		case <-ka.C:
			if !write(streamFrame(streamFrameKeepalive, nil)) {
				return nil, nil
			}
			ka.Reset(streamKeepalive)
			s.mu.Lock()
			s.last = streams.clock()
			s.mu.Unlock()
		case <-r.Context().Done():
			return nil, nil
		}
	}
}

func (a *App) handleStreamUp(w http.ResponseWriter, r *http.Request, p map[string]string) (*response, error) {
	sid := p["sid"]
	s, code := streams.lookup(sid)
	if s == nil {
		return textResponse(code, http.StatusText(code)), nil
	}
	q := r.URL.Query()
	body, err := io.ReadAll(io.LimitReader(r.Body, streamUpMax+1))
	if err != nil {
		return textResponse(http.StatusBadRequest, http.StatusText(http.StatusBadRequest)), nil
	}
	if len(body) > streamUpMax {
		return textResponse(http.StatusRequestEntityTooLarge, http.StatusText(http.StatusRequestEntityTooLarge)), nil
	}
	if v := q.Get("ack"); v != "" {
		off, err := strconv.ParseInt(v, 10, 64)
		s.mu.Lock()
		ok := err == nil && (s.release(off) || off < s.base)
		s.mu.Unlock()
		if !ok {
			return textResponse(http.StatusRequestedRangeNotSatisfiable, http.StatusText(http.StatusRequestedRangeNotSatisfiable)), nil
		}
	}
	if q.Get("seq") == "" {
		if len(body) > 0 || q.Get("ack") == "" {
			return textResponse(http.StatusBadRequest, http.StatusText(http.StatusBadRequest)), nil
		}
		s.mu.Lock()
		s.last = streams.clock()
		s.mu.Unlock()
		return &response{status: http.StatusNoContent, header: http.Header{}}, nil
	}
	seq, err := strconv.ParseInt(q.Get("seq"), 10, 64)
	if err != nil || seq < 0 {
		return textResponse(http.StatusBadRequest, http.StatusText(http.StatusBadRequest)), nil
	}
	s.wmu.Lock()
	defer s.wmu.Unlock()
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return textResponse(http.StatusGone, http.StatusText(http.StatusGone)), nil
	}
	s.last = streams.clock()
	switch {
	case seq < s.nextUp:
		s.mu.Unlock()
		return &response{status: http.StatusNoContent, header: http.Header{}}, nil // duplicate
	case seq >= s.nextUp+streamEarlyMax:
		s.mu.Unlock()
		return textResponse(http.StatusConflict, http.StatusText(http.StatusConflict)), nil
	}
	s.early[seq] = body
	var run [][]byte
	for {
		b, ok := s.early[s.nextUp]
		if !ok {
			break
		}
		delete(s.early, s.nextUp)
		run = append(run, b)
		s.nextUp++
	}
	s.mu.Unlock()
	for _, b := range run {
		if len(b) == 0 {
			continue
		}
		_ = s.backend.SetWriteDeadline(time.Now().Add(streamIdle))
		if _, err := s.backend.Write(b); err != nil {
			streams.close(sid, s)
			return textResponse(http.StatusGone, http.StatusText(http.StatusGone)), nil
		}
	}
	return &response{status: http.StatusNoContent, header: http.Header{}}, nil
}

func (a *App) handleStreamClose(w http.ResponseWriter, r *http.Request, p map[string]string) (*response, error) {
	sid := p["sid"]
	s, code := streams.lookup(sid)
	if s == nil {
		return textResponse(code, http.StatusText(code)), nil
	}
	streams.close(sid, s)
	return &response{status: http.StatusNoContent, header: http.Header{}}, nil
}
