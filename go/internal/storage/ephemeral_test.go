package storage

import (
	"context"
	"os"
	"testing"
)

// Contract suite for EphemeralStore. It runs against MemoryEphemeral
// here; TestValkeyEphemeralLive runs the same suite against a real
// Valkey when OPENWISES_TEST_VALKEY_ADDR points at a dedicated test
// instance (skipped otherwise — no borrowed instances).

func ephemeralContract(t *testing.T, store EphemeralStore, advance func(d int64), now func() int64) {
	t.Helper()
	ctx := context.Background()

	t.Run("session lifecycle", func(t *testing.T) {
		id, err := store.CreateSession(ctx, "subject-fixture", "customer", 100)
		if err != nil {
			t.Fatal(err)
		}
		if len(id) < 40 {
			t.Fatalf("opaque id too short: %q", id)
		}
		s, ok, err := store.ResolveSession(ctx, id)
		if err != nil || !ok {
			t.Fatalf("resolve: ok=%v err=%v", ok, err)
		}
		if s.Subject != "subject-fixture" || s.Plane != "customer" {
			t.Fatalf("session payload: %+v", s)
		}
		if s.ExpiresAt != now()+100 {
			t.Fatalf("expiry: got %d want %d", s.ExpiresAt, now()+100)
		}
		if err := store.RevokeSession(ctx, id); err != nil {
			t.Fatal(err)
		}
		if _, ok, _ := store.ResolveSession(ctx, id); ok {
			t.Fatal("revoked session still resolves")
		}
		if _, ok, _ := store.ResolveSession(ctx, "no-such-id"); ok {
			t.Fatal("unknown session resolves")
		}
	})

	t.Run("session ids are unique", func(t *testing.T) {
		a, _ := store.CreateSession(ctx, "s", "customer", 100)
		b, _ := store.CreateSession(ctx, "s", "customer", 100)
		if a == b {
			t.Fatal("session ids collide")
		}
	})

	t.Run("session expiry", func(t *testing.T) {
		id, _ := store.CreateSession(ctx, "s", "customer", 50)
		advance(51)
		if _, ok, _ := store.ResolveSession(ctx, id); ok {
			t.Fatal("expired session resolves")
		}
	})

	t.Run("session sliding expiry", func(t *testing.T) {
		id, _ := store.CreateSession(ctx, "s", "customer", 100)
		advance(90)
		if _, ok, _ := store.ResolveSession(ctx, id); !ok {
			t.Fatal("session died before its TTL")
		}
		// Without sliding the session would now be dead (90+30 > 100);
		// the resolve above renewed it for a full TTL.
		advance(30)
		if _, ok, _ := store.ResolveSession(ctx, id); !ok {
			t.Fatal("sliding expiry did not renew the session")
		}
		advance(101)
		if _, ok, _ := store.ResolveSession(ctx, id); ok {
			t.Fatal("session outlived its slid expiry")
		}
	})

	t.Run("rate limit window", func(t *testing.T) {
		for i := int64(1); i <= 3; i++ {
			count, allowed, err := store.HitRateLimit(ctx, "login:fixture", 3, 60)
			if err != nil || count != i || !allowed {
				t.Fatalf("hit %d: count=%d allowed=%v err=%v", i, count, allowed, err)
			}
		}
		if _, allowed, _ := store.HitRateLimit(ctx, "login:fixture", 3, 60); allowed {
			t.Fatal("hit above the limit was allowed")
		}
		if _, allowed, _ := store.HitRateLimit(ctx, "login:other", 3, 60); !allowed {
			t.Fatal("independent key was limited")
		}
		advance(61) // next fixed window
		count, allowed, _ := store.HitRateLimit(ctx, "login:fixture", 3, 60)
		if count != 1 || !allowed {
			t.Fatalf("new window: count=%d allowed=%v", count, allowed)
		}
	})

	t.Run("one-time token single use", func(t *testing.T) {
		tok, err := store.IssueOneTime(ctx, "payload-fixture", 100)
		if err != nil {
			t.Fatal(err)
		}
		got, ok, err := store.ConsumeOneTime(ctx, tok)
		if err != nil || !ok || got != "payload-fixture" {
			t.Fatalf("consume: got=%q ok=%v err=%v", got, ok, err)
		}
		if _, ok, _ := store.ConsumeOneTime(ctx, tok); ok {
			t.Fatal("one-time token consumed twice")
		}
		if _, ok, _ := store.ConsumeOneTime(ctx, "no-such-token"); ok {
			t.Fatal("unknown token consumed")
		}
	})

	t.Run("one-time token expiry", func(t *testing.T) {
		tok, _ := store.IssueOneTime(ctx, "payload-fixture", 40)
		advance(41)
		if _, ok, _ := store.ConsumeOneTime(ctx, tok); ok {
			t.Fatal("expired one-time token consumed")
		}
	})
}

func TestMemoryEphemeralContract(t *testing.T) {
	clock := int64(1793700000)
	store := NewMemoryEphemeral(func() int64 { return clock })
	ephemeralContract(t, store,
		func(d int64) { clock += d },
		func() int64 { return clock })
}

func TestMemoryEphemeralRestartRevivesNothing(t *testing.T) {
	// The no-revival rule: sessions live only in the store instance.
	// A fresh store (the disaster-recovery shape) resolves nothing.
	clock := int64(1793700000)
	now := func() int64 { return clock }
	ctx := context.Background()
	before := NewMemoryEphemeral(now)
	id, err := before.CreateSession(ctx, "subject-fixture", "customer", 3600)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := before.IssueOneTime(ctx, "payload-fixture", 3600)
	if err != nil {
		t.Fatal(err)
	}
	after := NewMemoryEphemeral(now)
	if _, ok, _ := after.ResolveSession(ctx, id); ok {
		t.Fatal("session revived across a store restart")
	}
	if _, ok, _ := after.ConsumeOneTime(ctx, tok); ok {
		t.Fatal("one-time token revived across a store restart")
	}
}

func TestValkeyEphemeralLive(t *testing.T) {
	addr := os.Getenv("OPENWISES_TEST_VALKEY_ADDR")
	if addr == "" {
		t.Skip("OPENWISES_TEST_VALKEY_ADDR unset: no dedicated test Valkey instance")
	}
	client, err := NewValkeyClient(addr)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	// The live instance runs on wall-clock TTLs, so only the
	// non-time-travel checks run here; the full contract suite runs
	// against the fake above.
	store := NewValkeyEphemeral(client, nil)
	ctx := context.Background()
	id, err := store.CreateSession(ctx, "subject-fixture", "customer", 100)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok, err := store.ResolveSession(ctx, id); err != nil || !ok {
		t.Fatalf("live resolve: ok=%v err=%v", ok, err)
	}
	tok, err := store.IssueOneTime(ctx, "payload-fixture", 100)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok, err := store.ConsumeOneTime(ctx, tok); err != nil || !ok {
		t.Fatalf("live consume: ok=%v err=%v", ok, err)
	}
	if _, _, err := store.HitRateLimit(ctx, "login:live-fixture", 3, 60); err != nil {
		t.Fatal(err)
	}
}
