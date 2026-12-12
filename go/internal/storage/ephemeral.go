package storage

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"sync"
	"time"
)

// EphemeralStore is the Valkey-side storage contract of the center
// (migration plan section 2.1). It carries ONLY expirable data — this
// slice covers three of the six pinned uses: opaque-id sessions,
// rate-limit counters, and one-time tokens. Two rules are contractual,
// not incidental:
//
//   - Everything stored has a TTL; an expired entry is indistinguishable
//     from an absent one.
//   - Recovery never revives old sessions: the store has no persistence
//     contract, a restarted/emptied store resolves nothing, and losing
//     all sessions on disaster recovery is the designed behaviour
//     (users log in again).
//
// Implementations: MemoryEphemeral (tests/fixtures) and ValkeyEphemeral
// (official valkey-go client; see valkey_adapter.go).
type EphemeralStore interface {
	// CreateSession stores a session under a fresh opaque id and
	// returns the id. The id is the only credential: unguessable,
	// meaningless, and carrying no account data by itself.
	CreateSession(ctx context.Context, subject, plane string, ttlSeconds int64) (string, error)
	// ResolveSession returns the session for id, sliding its expiry
	// forward by its original TTL (the plan's sliding session TTL).
	ResolveSession(ctx context.Context, id string) (*Session, bool, error)
	// RevokeSession drops a session immediately (logout, lockout,
	// password change).
	RevokeSession(ctx context.Context, id string) error
	// HitRateLimit counts one hit in the current fixed window for key
	// and reports the running count and whether it is within limit.
	HitRateLimit(ctx context.Context, key string, limit, windowSeconds int64) (count int64, allowed bool, err error)
	// IssueOneTime stores payload under a fresh one-time token.
	IssueOneTime(ctx context.Context, payload string, ttlSeconds int64) (string, error)
	// ConsumeOneTime returns the payload exactly once; a second
	// consume, an unknown token, or an expired token reports !ok.
	ConsumeOneTime(ctx context.Context, tok string) (string, bool, error)
}

// Session is a resolved ephemeral session.
type Session struct {
	ID        string
	Subject   string
	Plane     string // identity plane, e.g. "customer" / "admin"
	ExpiresAt int64  // epoch seconds
}

func opaqueID() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b[:]), nil
}

type memorySession struct {
	subject, plane string
	ttl, expiresAt int64
}

type memoryOneTime struct {
	payload   string
	expiresAt int64
}

type memoryWindow struct {
	start, count int64
}

// MemoryEphemeral is the in-memory EphemeralStore used by contract
// tests and local fixtures. It models the Valkey semantics precisely
// (TTL expiry, sliding sessions, single-use tokens, fixed windows) and,
// like a no-persistence Valkey, keeps nothing across instances: a new
// MemoryEphemeral resolves nothing from an old one.
type MemoryEphemeral struct {
	mu       sync.Mutex
	now      func() int64
	sessions map[string]*memorySession
	once     map[string]*memoryOneTime
	windows  map[string]*memoryWindow
}

// NewMemoryEphemeral builds a fake store; now may be nil (wall clock).
func NewMemoryEphemeral(now func() int64) *MemoryEphemeral {
	if now == nil {
		now = func() int64 { return time.Now().Unix() }
	}
	return &MemoryEphemeral{
		now:      now,
		sessions: map[string]*memorySession{},
		once:     map[string]*memoryOneTime{},
		windows:  map[string]*memoryWindow{},
	}
}

var _ EphemeralStore = (*MemoryEphemeral)(nil)

func (m *MemoryEphemeral) CreateSession(_ context.Context, subject, plane string, ttlSeconds int64) (string, error) {
	id, err := opaqueID()
	if err != nil {
		return "", err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sessions[id] = &memorySession{subject: subject, plane: plane, ttl: ttlSeconds, expiresAt: m.now() + ttlSeconds}
	return id, nil
}

func (m *MemoryEphemeral) ResolveSession(_ context.Context, id string) (*Session, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.sessions[id]
	if !ok {
		return nil, false, nil
	}
	now := m.now()
	if now >= s.expiresAt {
		delete(m.sessions, id)
		return nil, false, nil
	}
	s.expiresAt = now + s.ttl // sliding expiry
	return &Session{ID: id, Subject: s.subject, Plane: s.plane, ExpiresAt: s.expiresAt}, true, nil
}

func (m *MemoryEphemeral) RevokeSession(_ context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.sessions, id)
	return nil
}

func (m *MemoryEphemeral) HitRateLimit(_ context.Context, key string, limit, windowSeconds int64) (int64, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	start := now - (now % windowSeconds)
	w, ok := m.windows[key]
	if !ok || w.start != start {
		w = &memoryWindow{start: start}
		m.windows[key] = w
	}
	w.count++
	return w.count, w.count <= limit, nil
}

func (m *MemoryEphemeral) IssueOneTime(_ context.Context, payload string, ttlSeconds int64) (string, error) {
	tok, err := opaqueID()
	if err != nil {
		return "", err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.once[tok] = &memoryOneTime{payload: payload, expiresAt: m.now() + ttlSeconds}
	return tok, nil
}

func (m *MemoryEphemeral) ConsumeOneTime(_ context.Context, tok string) (string, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	o, ok := m.once[tok]
	if !ok {
		return "", false, nil
	}
	delete(m.once, tok) // single use, even when already expired
	if m.now() >= o.expiresAt {
		return "", false, nil
	}
	return o.payload, true, nil
}
