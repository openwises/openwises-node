package storage

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"path/filepath"
	"strings"
	"testing"
)

// Repository-protocol tests for the isolated admission store. The
// schema comes from the ACKed V2 SQLite text itself (fixtures), so the
// CHECK/UNIQUE/FK enforcement under test is the reviewed text, not a
// paraphrase.

const fixtureNow = int64(1793700000)

const fixtureObservation = `{"fixture":true}`

const fixtureFacts = `{"fixture":"created"}`

// realDigest is the sha256 of raw: the canonical digest the admission
// repository verifies beside every stored byte string, so fixtures
// that carry raw bytes must carry their real digest.
func realDigest(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func hexDigest(seed string) string {
	// 64 lowercase hex chars, shaped like a sha256 digest.
	h := ""
	for len(h) < 64 {
		h += "0123456789abcdef"
	}
	if seed != "" {
		h = strings.Repeat(seed, 64)[:64]
	}
	return h
}

func newAdmissionDB(t *testing.T, role string) *sql.DB {
	t.Helper()
	db, err := OpenAdmissionSQLite(filepath.Join(t.TempDir(), "admission.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if err := InitAdmissionSchema(context.Background(), db, admissionFixture(t, "ddl_v2_"+role+"_sqlite.sql")); err != nil {
		t.Fatalf("init %s schema: %v", role, err)
	}
	return db
}

func centerRecord() *AdmissionRecord {
	return &AdmissionRecord{
		ReservationID:     "res-fixture-1",
		OrderID:           "ord-fixture-1",
		OperatorID:        "op-fixture",
		InstanceID:        "inst-fixture",
		LocalUserID:       "user-fixture",
		BindingID:         "bind-fixture",
		RawContractHash:   hexDigest("a"),
		ObservationRaw:    fixtureObservation,
		ObservationDigest: realDigest(fixtureObservation),
		LocalPlanRef:      "plan-fixture",
		PolicyFingerprint: hexDigest("c"),
		State:             "reserved",
		MerchantProfile:   "profile-fixture",
		Environment:       "test",
		ContextHash:       hexDigest("d"),
		BindingRevision:   1,
	}
}

func firstEvent() AdmissionEvent {
	return AdmissionEvent{
		EventID:     "evt-fixture-1",
		Kind:        "observation",
		FactsRaw:    fixtureFacts,
		FactsDigest: realDigest(fixtureFacts),
		ActorRef:    "system-fixture",
		Created:     fixtureNow,
	}
}

func TestAdmissionCreateGetAndFirstEvent(t *testing.T) {
	ctx := context.Background()
	repo := NewCenterAdmissionRepo(newAdmissionDB(t, "center"))
	got, err := repo.Create(ctx, centerRecord(), firstEvent())
	if err != nil {
		t.Fatal(err)
	}
	if got.Version != 1 || got.State != "reserved" || got.ProviderSeen != 0 {
		t.Fatalf("created record: %+v", got)
	}
	if got.Created != fixtureNow || got.Updated != fixtureNow {
		t.Fatalf("timestamps not from event clock: %+v", got)
	}
	back, err := repo.Get(ctx, "res-fixture-1")
	if err != nil {
		t.Fatal(err)
	}
	if back.OrderID != "ord-fixture-1" || back.ObservationDigest != realDigest(fixtureObservation) {
		t.Fatalf("round trip mismatch: %+v", back)
	}
	events, err := repo.ListEvents(ctx, "res-fixture-1")
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || events[0].PriorVersion != 0 || events[0].NewVersion != 1 {
		t.Fatalf("first event alignment wrong: %+v", events)
	}
	if _, err := repo.Get(ctx, "res-missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing get: %v", err)
	}
}

func TestAdmissionCreateReplaySameDigest(t *testing.T) {
	ctx := context.Background()
	repo := NewCenterAdmissionRepo(newAdmissionDB(t, "center"))
	if _, err := repo.Create(ctx, centerRecord(), firstEvent()); err != nil {
		t.Fatal(err)
	}
	again, err := repo.Create(ctx, centerRecord(), firstEvent())
	if err != nil {
		t.Fatal(err)
	}
	if again.Version != 1 {
		t.Fatalf("replay bumped version: %+v", again)
	}
	events, _ := repo.ListEvents(ctx, "res-fixture-1")
	if len(events) != 1 {
		t.Fatalf("replay appended an event: %+v", events)
	}
}

func TestAdmissionCreateDigestConflict(t *testing.T) {
	ctx := context.Background()
	repo := NewCenterAdmissionRepo(newAdmissionDB(t, "center"))
	if _, err := repo.Create(ctx, centerRecord(), firstEvent()); err != nil {
		t.Fatal(err)
	}
	conflicting := centerRecord()
	conflicting.ObservationDigest = hexDigest("f")
	ev := firstEvent()
	ev.EventID = "evt-fixture-2"
	ev.Created = fixtureNow + 10
	out, err := repo.Create(ctx, conflicting, ev)
	if !errors.Is(err, ErrDigestConflict) {
		t.Fatalf("want ErrDigestConflict, got %v", err)
	}
	if out.ObservationDigest != realDigest(fixtureObservation) {
		t.Fatalf("original record not preserved: %+v", out)
	}
	if out.Version != 2 {
		t.Fatalf("conflict must bump version through CAS: %+v", out)
	}
	events, _ := repo.ListEvents(ctx, "res-fixture-1")
	if len(events) != 2 || events[1].Kind != "order_digest_conflict" ||
		events[1].PriorVersion != 1 || events[1].NewVersion != 2 {
		t.Fatalf("conflict event wrong: %+v", events)
	}
}

func TestAdmissionTransitionCAS(t *testing.T) {
	ctx := context.Background()
	repo := NewCenterAdmissionRepo(newAdmissionDB(t, "center"))
	if _, err := repo.Create(ctx, centerRecord(), firstEvent()); err != nil {
		t.Fatal(err)
	}
	ev := firstEvent()
	ev.EventID = "evt-fixture-2"
	ev.Kind = "transition"
	ev.Created = fixtureNow + 60
	next, err := repo.Transition(ctx, "res-fixture-1", 1, ev, func(rec *AdmissionRecord) error {
		rec.State = "creating"
		rec.ProviderSeen = 1 // payable_seen CHECK: creating requires seen
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if next.Version != 2 || next.State != "creating" || next.Updated != fixtureNow+60 {
		t.Fatalf("transition result: %+v", next)
	}
	// Stale CAS: replaying version 1 must fail and append nothing.
	ev.EventID = "evt-fixture-3"
	if _, err := repo.Transition(ctx, "res-fixture-1", 1, ev, func(rec *AdmissionRecord) error {
		rec.State = "issued"
		return nil
	}); !errors.Is(err, ErrVersionConflict) {
		t.Fatalf("want ErrVersionConflict, got %v", err)
	}
	events, _ := repo.ListEvents(ctx, "res-fixture-1")
	if len(events) != 2 {
		t.Fatalf("stale CAS appended an event: %+v", events)
	}
}

func TestAdmissionTransitionAtomicRollback(t *testing.T) {
	ctx := context.Background()
	repo := NewCenterAdmissionRepo(newAdmissionDB(t, "center"))
	if _, err := repo.Create(ctx, centerRecord(), firstEvent()); err != nil {
		t.Fatal(err)
	}
	ev := firstEvent()
	ev.EventID = "evt-fixture-2"
	ev.Kind = "closure"
	ev.Created = fixtureNow + 60
	// Terminal transition without the closure pair must fail as a
	// whole: no version bump, no event.
	if _, err := repo.Transition(ctx, "res-fixture-1", 1, ev, func(rec *AdmissionRecord) error {
		rec.State = "fulfilled"
		rec.ProviderSeen = 1
		return nil
	}); err == nil {
		t.Fatal("terminal transition without closure pair succeeded")
	}
	// A transition the schema itself rejects mid-transaction (creating
	// with provider_seen still 0 violates the payable_seen CHECK) must
	// likewise roll back both the update and its event.
	bad := firstEvent()
	bad.EventID = "evt-fixture-bad"
	bad.Kind = "transition"
	bad.Created = fixtureNow + 30
	if _, err := repo.Transition(ctx, "res-fixture-1", 1, bad, func(rec *AdmissionRecord) error {
		rec.State = "creating" // ProviderSeen deliberately left 0
		return nil
	}); err == nil {
		t.Fatal("schema-violating transition succeeded")
	}
	back, _ := repo.Get(ctx, "res-fixture-1")
	if back.Version != 1 || back.State != "reserved" {
		t.Fatalf("rollback left residue: %+v", back)
	}
	events, _ := repo.ListEvents(ctx, "res-fixture-1")
	if len(events) != 1 {
		t.Fatalf("rollback left an event: %+v", events)
	}
}

func TestAdmissionSlotLifecycle(t *testing.T) {
	ctx := context.Background()
	repo := NewCenterAdmissionRepo(newAdmissionDB(t, "center")).WithTerminalEvidenceVerifier(fixtureEvidenceVerifier{})
	if _, err := repo.Create(ctx, centerRecord(), firstEvent()); err != nil {
		t.Fatal(err)
	}
	// Second active admission for the same (instance, local user) slot.
	second := centerRecord()
	second.ReservationID = "res-fixture-2"
	second.OrderID = "ord-fixture-2"
	ev2 := firstEvent()
	ev2.EventID = "evt-fixture-2"
	if _, err := repo.Create(ctx, second, ev2); !errors.Is(err, ErrSlotOccupied) {
		t.Fatalf("want ErrSlotOccupied, got %v", err)
	}
	// Close the first; the slot frees and the second create succeeds.
	ev := firstEvent()
	ev.EventID = "evt-fixture-3"
	ev.Kind = "transition"
	ev.Created = fixtureNow + 60
	if _, err := repo.Transition(ctx, "res-fixture-1", 1, ev, func(rec *AdmissionRecord) error {
		rec.State = "creating"
		rec.ProviderSeen = 1
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	ev.EventID = "evt-fixture-4"
	ev.Kind = "closure"
	ev.Created = fixtureNow + 120
	raw, dig := `{"fixture":"closed"}`, realDigest(`{"fixture":"closed"}`)
	if _, err := repo.Transition(ctx, "res-fixture-1", 2, ev, func(rec *AdmissionRecord) error {
		rec.State = "fulfilled"
		rec.ClosureEvidenceRaw = &raw
		rec.ClosureEvidenceDigest = &dig
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := repo.Create(ctx, second, ev2); err != nil {
		t.Fatalf("create after terminal release: %v", err)
	}
}

func TestAdmissionAppendEventContinuity(t *testing.T) {
	ctx := context.Background()
	repo := NewCenterAdmissionRepo(newAdmissionDB(t, "center"))
	if _, err := repo.Create(ctx, centerRecord(), firstEvent()); err != nil {
		t.Fatal(err)
	}
	ev := firstEvent()
	ev.EventID = "evt-fixture-2"
	ev.ReservationID = "res-fixture-1"
	ev.PriorVersion = 7 // gap: does not match the live version
	ev.Created = fixtureNow + 30
	if _, err := repo.AppendEvent(ctx, ev); !errors.Is(err, ErrVersionConflict) {
		t.Fatalf("want ErrVersionConflict, got %v", err)
	}
	ev.PriorVersion = 1
	out, err := repo.AppendEvent(ctx, ev)
	if err != nil {
		t.Fatal(err)
	}
	if out.NewVersion != 2 {
		t.Fatalf("append alignment: %+v", out)
	}
	back, _ := repo.Get(ctx, "res-fixture-1")
	if back.Version != 2 {
		t.Fatalf("append did not bump the record version: %+v", back)
	}
}

func TestAdmissionMillisecondRejected(t *testing.T) {
	ctx := context.Background()
	repo := NewCenterAdmissionRepo(newAdmissionDB(t, "center"))
	ev := firstEvent()
	ev.Created = fixtureNow * 1000 // millisecond scale
	if _, err := repo.Create(ctx, centerRecord(), ev); !errors.Is(err, ErrTimestampUnit) {
		t.Fatalf("want ErrTimestampUnit, got %v", err)
	}
}

type staticResolver map[string]string

func (s staticResolver) ResolveNativeUser(local string) (string, error) {
	native, ok := s[local]
	if !ok {
		return "", errors.New("unmapped")
	}
	return native, nil
}

// ResolveLocalUser is the reverse edge of the B2 bijection: it returns
// the unique local id mapped to native, and errors when the reverse
// edge is missing or ambiguous (two local ids on one native id).
func (s staticResolver) ResolveLocalUser(native string) (string, error) {
	found := ""
	for local, n := range s {
		if n == native {
			if found != "" {
				return "", errors.New("ambiguous")
			}
			found = local
		}
	}
	if found == "" {
		return "", errors.New("unmapped")
	}
	return found, nil
}
func localRecord() *AdmissionRecord {
	return &AdmissionRecord{
		ReservationID:      "res-local-1",
		OrderID:            "ord-local-1",
		OperatorID:         "op-fixture",
		InstanceID:         "inst-pinned",
		LocalUserID:        "user-fixture",
		BindingID:          "bind-fixture",
		RawContractHash:    hexDigest("a"),
		ObservationRaw:     fixtureObservation,
		ObservationDigest:  realDigest(fixtureObservation),
		PolicyGeneration:   "gen-fixture-1",
		GatewayWriterOwner: "writer-fixture",
		State:              "reserved",
		BindingRevision:    1,
	}
}

func TestAdmissionLocalRoleB2Gates(t *testing.T) {
	ctx := context.Background()
	db := newAdmissionDB(t, "instance")
	resolver := staticResolver{"user-fixture": "native-fixture"}

	t.Run("pinned mismatch denied", func(t *testing.T) {
		repo := NewLocalAdmissionRepo(db, "inst-other", resolver)
		if _, err := repo.Create(ctx, localRecord(), firstEvent()); !errors.Is(err, ErrPinnedInstance) {
			t.Fatalf("want ErrPinnedInstance, got %v", err)
		}
	})
	t.Run("no resolver denies admission", func(t *testing.T) {
		repo := NewLocalAdmissionRepo(db, "inst-pinned", nil)
		if _, err := repo.Create(ctx, localRecord(), firstEvent()); !errors.Is(err, ErrMappingUnverified) {
			t.Fatalf("want ErrMappingUnverified, got %v", err)
		}
	})
	t.Run("unmapped user denied", func(t *testing.T) {
		repo := NewLocalAdmissionRepo(db, "inst-pinned", staticResolver{})
		if _, err := repo.Create(ctx, localRecord(), firstEvent()); !errors.Is(err, ErrMappingUnverified) {
			t.Fatalf("want ErrMappingUnverified, got %v", err)
		}
	})
	t.Run("verified mapping creates with native key", func(t *testing.T) {
		repo := NewLocalAdmissionRepo(db, "inst-pinned", resolver)
		got, err := repo.Create(ctx, localRecord(), firstEvent())
		if err != nil {
			t.Fatal(err)
		}
		if got.NativeUserID != "native-fixture" || got.Version != 1 {
			t.Fatalf("local create: %+v", got)
		}
		// The local slot is the native user: a second active record for
		// the same native user is refused even under another local id
		// the resolver maps to the same native user.
		second := localRecord()
		second.ReservationID = "res-local-2"
		second.OrderID = "ord-local-2"
		second.LocalUserID = "user-alias"
		aliasRepo := NewLocalAdmissionRepo(db, "inst-pinned",
			staticResolver{"user-alias": "native-fixture"})
		ev := firstEvent()
		ev.EventID = "evt-fixture-9"
		if _, err := aliasRepo.Create(ctx, second, ev); !errors.Is(err, ErrSlotOccupied) {
			t.Fatalf("want ErrSlotOccupied for aliased native slot, got %v", err)
		}
	})
}
