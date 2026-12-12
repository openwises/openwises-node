package modproxy

// Seat errors for the IDE (node 1.0.15, browser IDE port): modproxy sees
// every refused or failed API call of a seat, so it keeps the latest one
// per account in memory and the usage endpoint returns it ("last_error"),
// with the time of the last call that went through ("last_ok"). The
// OpenWises IDE extension shows one actionable line from it and reports it
// as a diagnostics event (kind seat_error). Classes are plain words; no
// message text, prompt, key or upstream name is kept.

import (
	"context"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Seat error classes (the extension and the main site map them to text).
const (
	SeatErrAllowance     = "allowance"      // a 5-hour / weekly / 30-day allowance is used up
	SeatErrExpired       = "seat_expired"   // the seat (plan) ended or was revoked
	SeatErrModelDenied   = "model_denied"   // the model is not in the seat's plan
	SeatErrConcurrency   = "concurrency"    // too many requests at once
	SeatErrNodeBusy      = "node_busy"      // the node's own busy / owner-pause message
	SeatErrRateLimited   = "rate_limited"   // another 429 from the node gateway
	SeatErrUpstreamAuth  = "upstream_auth"  // the node gateway refused its key (401/403)
	SeatErrKeySpent      = "key_spent"      // the node gateway key has no balance left (402)
	SeatErrUpstreamError = "upstream_error" // the node gateway failed (5xx / other 4xx)
	SeatErrUnavailable   = "unavailable"    // this node could not check access or meter (503)
	SeatErrBlocked       = "content_blocked"
	SeatErrNodePaused    = "node_paused" // the node weekly upstream stop line (1.0.15)
)

// SeatError is the latest refused or failed call of one account.
type SeatError struct {
	Class  string `json:"class"`
	Status int    `json:"status"`
	Family string `json:"family,omitempty"`
	Window string `json:"window,omitempty"`
	At     int64  `json:"at"`
}

type seatErrors struct {
	mu    sync.Mutex
	last  map[int64]SeatError
	ok    map[int64]int64
	saved map[int64]SeatError // last value written to kv_store
}

func (s *seatErrors) note(uid int64, e SeatError) {
	if uid <= 0 || e.Class == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.last == nil {
		s.last = map[int64]SeatError{}
	}
	if len(s.last) > 10000 { // bounded: a node has far fewer seats
		s.last = map[int64]SeatError{}
	}
	s.last[uid] = e
}

func (s *seatErrors) success(uid int64, at int64) {
	if uid <= 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ok == nil {
		s.ok = map[int64]int64{}
	}
	if len(s.ok) > 10000 {
		s.ok = map[int64]int64{}
	}
	s.ok[uid] = at
	delete(s.last, uid) // a call went through: the earlier error is over
}

// get returns the latest error (nil: none) and the last success (0: none).
func (s *seatErrors) get(uid int64) (*SeatError, int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	okAt := s.ok[uid]
	if e, ok := s.last[uid]; ok {
		return &e, okAt
	}
	return nil, okAt
}

// noteSeatError records a refusal of uid now.
func (p *Proxy) noteSeatError(uid int64, class string, status int, family, window string) {
	e := SeatError{Class: class, Status: status, Family: family, Window: window, At: p.Now().Unix()}
	p.seatErr.note(uid, e)
	p.persistSeatError(uid, &e)
}

// seatCall carries what the forward step learned about one API call back to
// proxyAPI (which knows the account).
type seatCall struct {
	class, family, window string
	codexRefused          bool // the upstream refused the model for a ChatGPT-login account
}

// gatewayUnknownModel reports the node gateway's "unknown model" 404: the
// gateway lists a family's models only while one of its accounts is on, so
// for a Claude/Codex model it means the node has no usable account.
func gatewayUnknownModel(raw []byte) bool {
	s := string(raw)
	return strings.Contains(s, `"not_found_error"`) && strings.Contains(s, "unknown model")
}

type seatCallKey struct{}

func withSeatCall(r *http.Request) (*http.Request, *seatCall) {
	c := &seatCall{}
	return r.WithContext(context.WithValue(r.Context(), seatCallKey{}, c)), c
}

func seatCallOf(ctx context.Context) *seatCall {
	c, _ := ctx.Value(seatCallKey{}).(*seatCall)
	return c
}

// cutWindow splits a cut period ("claude-h5" for family allowances,
// "week" for dollar limits) into family and window.
func cutWindow(period string) (family, window string) {
	if f, w, ok := strings.Cut(period, "-"); ok {
		return f, w
	}
	return "", period
}

// statusWriter remembers the status written to the client.
type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(b)
}

func (w *statusWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// forwardClass is the class of a forwarded call's final status (""
// for success or a client error the user caused, such as a bad request).
func forwardClass(status int, c *seatCall) string {
	if c != nil && c.class != "" {
		return c.class
	}
	switch {
	case status == 0 || status < 400:
		return ""
	case status == 429:
		return SeatErrRateLimited
	case status == 401 || status == 403:
		return SeatErrUpstreamAuth
	case status == 402:
		return SeatErrKeySpent
	case status == 400 || status == 404 || status == 413 || status == 422:
		return "" // the request itself (model name, size): not a seat problem
	default:
		return SeatErrUpstreamError
	}
}

// seatErrorFresh is how long the IDE keeps showing an error without a
// newer successful call.
const seatErrorFresh = 15 * time.Minute
