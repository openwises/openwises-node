package desktopapi

import "sync"

// Limits (docs/desktop-api.md §2.2).
const (
	APILimit       = 120 // requests per minute per grant
	WorkspaceLimit = 30  // workspace reads per minute per grant
	TokenLimit     = 30  // token/revoke requests per minute per IP
	TokenFailLimit = 10  // failed code/refresh attempts per minute per IP
	LimitWindow    = 60
)

// Limiter is a process-local fixed-window counter.
type Limiter struct {
	mu      sync.Mutex
	buckets map[string]*bucket
}

type bucket struct {
	window int64
	count  int
}

// NewLimiter returns an empty limiter.
func NewLimiter() *Limiter { return &Limiter{buckets: map[string]*bucket{}} }

// Allow counts one event for key and reports whether it is within limit
// per LimitWindow seconds; when not, retry is the seconds to wait.
func (l *Limiter) Allow(key string, limit int, now int64) (ok bool, retry int64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	w := now - now%LimitWindow
	if len(l.buckets) > 50000 {
		for k, b := range l.buckets {
			if b.window < w {
				delete(l.buckets, k)
			}
		}
	}
	b := l.buckets[key]
	if b == nil || b.window != w {
		b = &bucket{window: w}
		l.buckets[key] = b
	}
	if b.count >= limit {
		return false, w + LimitWindow - now
	}
	b.count++
	return true, 0
}

// Over reports whether key is already at limit (without counting).
func (l *Limiter) Over(key string, limit int, now int64) (bool, int64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	w := now - now%LimitWindow
	if b := l.buckets[key]; b != nil && b.window == w && b.count >= limit {
		return true, w + LimitWindow - now
	}
	return false, 0
}
