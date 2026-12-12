package configchannel_test

import (
	"context"
	"database/sql"
	"errors"
	"sync"
	"testing"

	"openwises/platform/internal/configchannel"
	"openwises/platform/internal/feedback"
)

type feedbackWireOwner struct {
	mu         sync.Mutex
	db         *sql.DB
	failure    error
	authorized int
}

func (m *feedbackWireOwner) UsesAccountsDB(db *sql.DB) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.db == db
}
func (m *feedbackWireOwner) set(db *sql.DB, failure error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.db, m.failure = db, failure
}
func (m *feedbackWireOwner) count() int { m.mu.Lock(); defer m.mu.Unlock(); return m.authorized }
func (m *feedbackWireOwner) Perform(ctx context.Context, operation string, payload map[string]any, actor string) (map[string]any, error) {
	if err := configchannel.AuthorizeManagementActor(ctx, actor); err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.authorized++
	if m.failure != nil {
		return nil, m.failure
	}
	return map[string]any{"recorded": true}, nil
}

func TestFeedbackManagementCapabilityAndErrorsOverUIDWire(t *testing.T) {
	f := newFixture(t)
	owner := &feedbackWireOwner{db: f.a.DB()}
	f.business.Feedback = owner
	if _, err := owner.Perform(context.Background(), "action", nil, "real-admin"); err == nil {
		t.Fatal("untrusted service invocation accepted an actor string")
	}
	_, path := f.serve(t, "feedback-wire.sock", f.uid)
	transport := configchannel.NewUnixTransport(path, f.uid)
	if _, err := transport.Request(context.Background(), "feedback.action", map[string]any{}, "real-admin"); err != nil || owner.count() != 1 {
		t.Fatal("authenticated fixed dispatch did not bind its management actor")
	}
	for _, failure := range []error{feedback.ErrConflict, feedback.ErrQuota, feedback.ErrNotFound, feedback.ErrPermission, feedback.ErrUncertain} {
		owner.set(f.a.DB(), failure)
		_, err := transport.Request(context.Background(), "feedback.action", map[string]any{}, "real-admin")
		if !errors.Is(err, failure) {
			t.Fatal("typed feedback failure was lost across the real Unix socket")
		}
	}
	other := newFixture(t)
	owner.set(other.a.DB(), nil)
	before := owner.count()
	if _, err := transport.Request(context.Background(), "feedback.read", map[string]any{}, "real-admin"); err == nil || owner.count() != before {
		t.Fatal("manager over another customer store was reached")
	}
	owner.set(f.a.DB(), nil)
	wrongPeer := configchannel.NewUnixTransport(path, f.uid+1)
	if _, err := wrongPeer.Request(context.Background(), "feedback.read", map[string]any{}, "real-admin"); err == nil {
		t.Fatal("unexpected configuration service UID was accepted")
	}
}
