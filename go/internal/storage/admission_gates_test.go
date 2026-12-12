package storage

import (
	"context"
	"errors"
	"testing"
)

// Negative golden cases for the admission acceptance boundaries found
// by the independent M1 differential review (2026-11-04): each test
// reproduces one reproduced gap class against the isolated SQLite
// store and pins the denying behavior. The five positive protocol
// cases in admission_test.go must stay green alongside these.

func centerRec(resID, orderID, user string) *AdmissionRecord {
	r := centerRecord()
	r.ReservationID = resID
	r.OrderID = orderID
	r.LocalUserID = user
	return r
}

func localRec(instanceID, localUser, resID, orderID string) *AdmissionRecord {
	r := localRecord()
	r.InstanceID = instanceID
	r.LocalUserID = localUser
	r.ReservationID = resID
	r.OrderID = orderID
	return r
}

func laterEvent(id, kind string, at int64) AdmissionEvent {
	ev := firstEvent()
	ev.EventID = id
	ev.Kind = kind
	ev.Created = at
	return ev
}

func strPtr(s string) *string { return &s }
func firstEventFor(id string) AdmissionEvent {
	ev := firstEvent()
	ev.EventID = id
	return ev
}

// fixtureEvidenceVerifier is a synthetic TerminalEvidenceVerifier: it
// attests every session ref and returns closure evidence bound to the
// record's own session, verified at the record's last update.
type fixtureEvidenceVerifier struct{}

func (fixtureEvidenceVerifier) VerifySessionRef(ctx context.Context, rec *AdmissionRecord, sessionRef string) error {
	return nil
}

func (fixtureEvidenceVerifier) VerifyClosure(ctx context.Context, rec *AdmissionRecord, targetState string, raw []byte) (*ClosureEvidence, error) {
	ref := ""
	if rec.ProviderSessionRef != nil {
		ref = *rec.ProviderSessionRef
	}
	return &ClosureEvidence{Type: "synthetic_get_receipt", ProviderRef: ref, FreshAt: rec.Updated}, nil
}

// scriptedVerifier returns exactly the proof it was configured with,
// so tests can script mismatched or stale evidence.
type scriptedVerifier struct {
	sessionErr error
	proof      *ClosureEvidence
	proofErr   error
}

func (v scriptedVerifier) VerifySessionRef(ctx context.Context, rec *AdmissionRecord, sessionRef string) error {
	return v.sessionErr
}

func (v scriptedVerifier) VerifyClosure(ctx context.Context, rec *AdmissionRecord, targetState string, raw []byte) (*ClosureEvidence, error) {
	return v.proof, v.proofErr
}

// forwardOnlyResolver implements only the original one-direction
// LocalUserResolver: it cannot prove a bijection and must be denied.
type forwardOnlyResolver map[string]string

func (f forwardOnlyResolver) ResolveNativeUser(local string) (string, error) {
	native, ok := f[local]
	if !ok {
		return "", errors.New("unmapped")
	}
	return native, nil
}

// Gap 1: a local database serves exactly one pinned instance; a
// second constructor identity must not mix its rows into the same DB.
func TestAdmissionGapMixedInstanceDatabaseDenied(t *testing.T) {
	ctx := context.Background()
	db := newAdmissionDB(t, "instance")
	repoA := NewLocalAdmissionRepo(db, "inst_A", staticResolver{"user_A": "native_A"})
	if _, err := repoA.Create(ctx, localRec("inst_A", "user_A", "res-g1a", "ord-g1a"), firstEvent()); err != nil {
		t.Fatal(err)
	}
	repoB := NewLocalAdmissionRepo(db, "inst_B", staticResolver{"user_B": "native_B"})
	if _, err := repoB.Create(ctx, localRec("inst_B", "user_B", "res-g1b", "ord-g1b"), firstEvent()); !errors.Is(err, ErrPinnedInstance) {
		t.Fatalf("want ErrPinnedInstance for second instance in one DB, got %v", err)
	}
	var n int
	if err := db.QueryRowContext(ctx,
		"SELECT COUNT(DISTINCT instance_id) FROM operator_local_admissions").Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("database holds %d distinct instances, want 1", n)
	}
}

// Gap 2: the stored-parent pin applies to the order lookup too: a
// foreign instance's replay must not return the row, and its conflict
// must not bump the foreign row's version.
func TestAdmissionGapCrossInstanceReplayAndConflictDenied(t *testing.T) {
	ctx := context.Background()
	db := newAdmissionDB(t, "instance")
	repoA := NewLocalAdmissionRepo(db, "inst_A", staticResolver{"user_A": "native_A"})
	if _, err := repoA.Create(ctx, localRec("inst_A", "user_A", "res-g2a", "ord-g2a"), firstEvent()); err != nil {
		t.Fatal(err)
	}
	repoB := NewLocalAdmissionRepo(db, "inst_B", staticResolver{"user_B": "native_B"})
	out, err := repoB.Create(ctx, localRec("inst_B", "user_B", "res-g2b", "ord-g2a"), firstEvent())
	if err == nil || out != nil {
		t.Fatalf("cross-instance replay returned (%+v, %v), want denial", out, err)
	}
	conflicting := localRec("inst_B", "user_B", "res-g2c", "ord-g2a")
	conflicting.RawContractHash = hexDigest("f")
	out, err = repoB.Create(ctx, conflicting, firstEvent())
	if err == nil || out != nil {
		t.Fatalf("cross-instance conflict returned (%+v, %v), want denial", out, err)
	}
	back, err := repoA.Get(ctx, "res-g2a")
	if err != nil {
		t.Fatal(err)
	}
	if back.Version != 1 {
		t.Fatalf("foreign conflict bumped the stored version: %+v", back)
	}
}

// Gap 3: the mapping is re-verified against CURRENT resolver state on
// every CRUD operation; revoking it after creation denies them all.
func TestAdmissionGapRevokedMappingDeniesAllCRUD(t *testing.T) {
	ctx := context.Background()
	db := newAdmissionDB(t, "instance")
	resolver := staticResolver{"user-fixture": "native-fixture"}
	repo := NewLocalAdmissionRepo(db, "inst-pinned", resolver)
	if _, err := repo.Create(ctx, localRecord(), firstEvent()); err != nil {
		t.Fatal(err)
	}
	delete(resolver, "user-fixture")
	if _, err := repo.Get(ctx, "res-local-1"); !errors.Is(err, ErrMappingUnverified) {
		t.Fatalf("Get after revocation: %v", err)
	}
	if _, err := repo.ListEvents(ctx, "res-local-1"); !errors.Is(err, ErrMappingUnverified) {
		t.Fatalf("ListEvents after revocation: %v", err)
	}
	ev := laterEvent("ev-g3-2", "transition", fixtureNow+60)
	if _, err := repo.Transition(ctx, "res-local-1", 1, ev, func(rec *AdmissionRecord) error {
		rec.State = "held_review"
		return nil
	}); !errors.Is(err, ErrMappingUnverified) {
		t.Fatalf("Transition after revocation: %v", err)
	}
	ev.ReservationID = "res-local-1"
	ev.PriorVersion = 1
	if _, err := repo.AppendEvent(ctx, ev); !errors.Is(err, ErrMappingUnverified) {
		t.Fatalf("AppendEvent after revocation: %v", err)
	}
}

// Gap 4: an aliased (non-bijective) mapping is denied before the
// first admission, and a forward-only resolver cannot prove the
// bijection at all.
func TestAdmissionGapAliasMappingDenied(t *testing.T) {
	ctx := context.Background()
	t.Run("alias denied before first admission", func(t *testing.T) {
		db := newAdmissionDB(t, "instance")
		resolver := staticResolver{"user_A": "native_A", "alias_A": "native_A"}
		repo := NewLocalAdmissionRepo(db, "inst-pinned", resolver)
		rec := localRec("inst-pinned", "user_A", "res-g4a", "ord-g4a")
		if _, err := repo.Create(ctx, rec, firstEvent()); !errors.Is(err, ErrMappingUnverified) {
			t.Fatalf("want ErrMappingUnverified for aliased mapping, got %v", err)
		}
	})
	t.Run("forward-only resolver denied", func(t *testing.T) {
		db := newAdmissionDB(t, "instance")
		repo := NewLocalAdmissionRepo(db, "inst-pinned",
			forwardOnlyResolver{"user-fixture": "native-fixture"})
		if _, err := repo.Create(ctx, localRecord(), firstEvent()); !errors.Is(err, ErrMappingUnverified) {
			t.Fatalf("want ErrMappingUnverified for forward-only resolver, got %v", err)
		}
	})
}

// walkToCreating creates one center record and moves it to creating
// with provider_seen latched, returning the repository.
func walkToCreating(t *testing.T, repo *SQLiteAdmissionRepo, resID, orderID, user string) {
	t.Helper()
	ctx := context.Background()
	if _, err := repo.Create(ctx, centerRec(resID, orderID, user), firstEventFor("ev-walk-1-"+resID)); err != nil {
		t.Fatal(err)
	}
	ev := laterEvent("ev-walk-2-"+resID, "transition", fixtureNow+60)
	if _, err := repo.Transition(ctx, resID, 1, ev, func(rec *AdmissionRecord) error {
		rec.State = "creating"
		rec.ProviderSeen = 1
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func bindSession(t *testing.T, repo *SQLiteAdmissionRepo, resID, session string, version int64) {
	t.Helper()
	ev := laterEvent("ev-bind-"+resID, "transition", fixtureNow+120)
	if _, err := repo.Transition(context.Background(), resID, version, ev, func(rec *AdmissionRecord) error {
		rec.ProviderSessionRef = strPtr(session)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func closureAttempt(repo *SQLiteAdmissionRepo, resID string, version int64, at int64) (*AdmissionRecord, error) {
	raw := `{"kind":"closure","provider_ref":"cs_mine"}`
	ev := laterEvent("ev-close-"+resID, "closure", at)
	return repo.Transition(context.Background(), resID, version, ev, func(rec *AdmissionRecord) error {
		rec.State = "fulfilled"
		rec.ClosureEvidenceRaw = strPtr(raw)
		rec.ClosureEvidenceDigest = strPtr(realDigest(raw))
		return nil
	})
}

// Gap 5: terminal transitions and provider-session bindings require a
// trusted evidence adapter whose proof binds to the session recorded
// on the row itself; absent or mismatched proof denies (fail-closed).
func TestAdmissionGapTerminalEvidenceGate(t *testing.T) {
	ctx := context.Background()

	t.Run("no verifier denies session binding and terminal", func(t *testing.T) {
		repo := NewCenterAdmissionRepo(newAdmissionDB(t, "center"))
		walkToCreating(t, repo, "res-g5a", "ord-g5a", "user-g5")
		ev := laterEvent("ev-g5a-3", "transition", fixtureNow+120)
		if _, err := repo.Transition(ctx, "res-g5a", 2, ev, func(rec *AdmissionRecord) error {
			rec.ProviderSessionRef = strPtr("cs_unverified")
			return nil
		}); !errors.Is(err, ErrEvidenceUnverified) {
			t.Fatalf("session binding without verifier: %v", err)
		}
		if _, err := closureAttempt(repo, "res-g5a", 2, fixtureNow+180); !errors.Is(err, ErrEvidenceUnverified) {
			t.Fatalf("terminal without verifier: %v", err)
		}
		back, err := repo.Get(ctx, "res-g5a")
		if err != nil {
			t.Fatal(err)
		}
		if back.State != "creating" || back.Version != 2 {
			t.Fatalf("denied operations mutated the record: %+v", back)
		}
	})

	t.Run("evidence must bind to the row session", func(t *testing.T) {
		verifier := scriptedVerifier{proof: &ClosureEvidence{
			Type: "get_receipt", ProviderRef: "cs_other", FreshAt: fixtureNow + 240}}
		repo := NewCenterAdmissionRepo(newAdmissionDB(t, "center")).WithTerminalEvidenceVerifier(verifier)
		walkToCreating(t, repo, "res-g5b", "ord-g5b", "user-g5")
		bindSession(t, repo, "res-g5b", "cs_mine", 2)
		if _, err := closureAttempt(repo, "res-g5b", 3, fixtureNow+240); !errors.Is(err, ErrEvidenceUnverified) {
			t.Fatalf("closure evidence bound to another session: %v", err)
		}
	})

	t.Run("stale evidence denied", func(t *testing.T) {
		verifier := scriptedVerifier{proof: &ClosureEvidence{
			Type: "get_receipt", ProviderRef: "cs_mine", FreshAt: fixtureNow - 5}}
		repo := NewCenterAdmissionRepo(newAdmissionDB(t, "center")).WithTerminalEvidenceVerifier(verifier)
		walkToCreating(t, repo, "res-g5c", "ord-g5c", "user-g5")
		bindSession(t, repo, "res-g5c", "cs_mine", 2)
		if _, err := closureAttempt(repo, "res-g5c", 3, fixtureNow+240); !errors.Is(err, ErrEvidenceUnverified) {
			t.Fatalf("stale closure evidence: %v", err)
		}
	})

	t.Run("verified closure fulfills and frees the slot", func(t *testing.T) {
		verifier := scriptedVerifier{proof: &ClosureEvidence{
			Type: "get_receipt", ProviderRef: "cs_mine", FreshAt: fixtureNow + 240}}
		repo := NewCenterAdmissionRepo(newAdmissionDB(t, "center")).WithTerminalEvidenceVerifier(verifier)
		walkToCreating(t, repo, "res-g5d", "ord-g5d", "user-g5")
		bindSession(t, repo, "res-g5d", "cs_mine", 2)
		out, err := closureAttempt(repo, "res-g5d", 3, fixtureNow+240)
		if err != nil {
			t.Fatal(err)
		}
		if out.State != "fulfilled" || out.Version != 4 {
			t.Fatalf("verified closure result: %+v", out)
		}
		if _, err := repo.Create(ctx, centerRec("res-g5e", "ord-g5e", "user-g5"), firstEventFor("ev-g5e-1")); err != nil {
			t.Fatalf("slot not freed after verified terminal: %v", err)
		}
	})
}

// Gap 6: terminal states are closed (no reopening, with or without a
// successor in the slot) and provider_seen is a one-way latch.
func TestAdmissionGapTerminalClosedAndSeenLatch(t *testing.T) {
	ctx := context.Background()
	repo := NewCenterAdmissionRepo(newAdmissionDB(t, "center")).WithTerminalEvidenceVerifier(fixtureEvidenceVerifier{})
	walkToCreating(t, repo, "res-g6a", "ord-g6a", "user-g6")
	raw := `{"fixture":"closed"}`
	ev := laterEvent("ev-g6-close", "closure", fixtureNow+120)
	if _, err := repo.Transition(ctx, "res-g6a", 2, ev, func(rec *AdmissionRecord) error {
		rec.State = "fulfilled"
		rec.ClosureEvidenceRaw = strPtr(raw)
		rec.ClosureEvidenceDigest = strPtr(realDigest(raw))
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	ev = laterEvent("ev-g6-reopen", "transition", fixtureNow+180)
	if _, err := repo.Transition(ctx, "res-g6a", 3, ev, func(rec *AdmissionRecord) error {
		rec.State = "held_review"
		rec.ProviderSeen = 0
		rec.BindingRevision = 999
		return nil
	}); !errors.Is(err, ErrTerminalClosed) {
		t.Fatalf("reopening a terminal record: %v", err)
	}
	back, err := repo.Get(ctx, "res-g6a")
	if err != nil {
		t.Fatal(err)
	}
	if back.State != "fulfilled" || back.Version != 3 || back.ProviderSeen != 1 || back.BindingRevision != 1 {
		t.Fatalf("terminal record changed by reopen attempt: %+v", back)
	}

	walkToCreating(t, repo, "res-g6b", "ord-g6b", "user-g6b")
	ev = laterEvent("ev-g6-unsee", "transition", fixtureNow+180)
	if _, err := repo.Transition(ctx, "res-g6b", 2, ev, func(rec *AdmissionRecord) error {
		rec.State = "reserved"
		rec.ProviderSeen = 0
		return nil
	}); !errors.Is(err, ErrTransitionDenied) {
		t.Fatalf("provider_seen reset on active record: %v", err)
	}
}

// Gap 7: canonical bytes are validated — a digest must be the sha256
// of the exact bytes it names, and a record's first event must be its
// observation.
func TestAdmissionGapCanonicalValidation(t *testing.T) {
	ctx := context.Background()
	t.Run("wrong observation digest denied", func(t *testing.T) {
		repo := NewCenterAdmissionRepo(newAdmissionDB(t, "center"))
		rec := centerRec("res-g7a", "ord-g7a", "user-g7")
		rec.ObservationDigest = realDigest(`{"other":true}`)
		if _, err := repo.Create(ctx, rec, firstEvent()); !errors.Is(err, ErrCanonicalMismatch) {
			t.Fatalf("want ErrCanonicalMismatch, got %v", err)
		}
	})
	t.Run("first event must be the observation", func(t *testing.T) {
		repo := NewCenterAdmissionRepo(newAdmissionDB(t, "center"))
		ev := laterEvent("ev-g7b", "transition", fixtureNow)
		if _, err := repo.Create(ctx, centerRec("res-g7b", "ord-g7b", "user-g7"), ev); err == nil {
			t.Fatal("create with a transition first event succeeded")
		}
		if _, err := repo.Get(ctx, "res-g7b"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("denied create left a record: %v", err)
		}
	})
	t.Run("wrong facts digest denied on create", func(t *testing.T) {
		repo := NewCenterAdmissionRepo(newAdmissionDB(t, "center"))
		ev := firstEvent()
		ev.FactsDigest = realDigest(`{"forged":true}`)
		if _, err := repo.Create(ctx, centerRec("res-g7c", "ord-g7c", "user-g7"), ev); !errors.Is(err, ErrCanonicalMismatch) {
			t.Fatalf("want ErrCanonicalMismatch, got %v", err)
		}
	})
	t.Run("wrong facts digest denied on transition", func(t *testing.T) {
		repo := NewCenterAdmissionRepo(newAdmissionDB(t, "center"))
		if _, err := repo.Create(ctx, centerRec("res-g7d", "ord-g7d", "user-g7"), firstEvent()); err != nil {
			t.Fatal(err)
		}
		ev := laterEvent("ev-g7d-2", "transition", fixtureNow+60)
		ev.FactsDigest = realDigest(`{"forged":true}`)
		if _, err := repo.Transition(ctx, "res-g7d", 1, ev, func(rec *AdmissionRecord) error {
			rec.State = "held_review"
			return nil
		}); !errors.Is(err, ErrCanonicalMismatch) {
			t.Fatalf("want ErrCanonicalMismatch, got %v", err)
		}
	})
}

// Gap 8: the read side reconstructs the event history; a deleted or
// tampered history is detected instead of silently trusted.
func TestAdmissionGapHistoryIntegrity(t *testing.T) {
	ctx := context.Background()
	t.Run("deleted history detected", func(t *testing.T) {
		db := newAdmissionDB(t, "center")
		repo := NewCenterAdmissionRepo(db)
		if _, err := repo.Create(ctx, centerRec("res-g8a", "ord-g8a", "user-g8"), firstEvent()); err != nil {
			t.Fatal(err)
		}
		if _, err := db.ExecContext(ctx,
			"DELETE FROM operator_admission_events WHERE reservation_id = ?", "res-g8a"); err != nil {
			t.Fatal(err)
		}
		if _, err := repo.Get(ctx, "res-g8a"); !errors.Is(err, ErrHistoryBroken) {
			t.Fatalf("Get with deleted history: %v", err)
		}
		if _, err := repo.ListEvents(ctx, "res-g8a"); !errors.Is(err, ErrHistoryBroken) {
			t.Fatalf("ListEvents with deleted history: %v", err)
		}
	})
	t.Run("tampered event facts detected", func(t *testing.T) {
		db := newAdmissionDB(t, "center")
		repo := NewCenterAdmissionRepo(db)
		if _, err := repo.Create(ctx, centerRec("res-g8b", "ord-g8b", "user-g8"), firstEvent()); err != nil {
			t.Fatal(err)
		}
		if _, err := db.ExecContext(ctx,
			"UPDATE operator_admission_events SET facts_raw = ? WHERE reservation_id = ?",
			`{"tampered":true}`, "res-g8b"); err != nil {
			t.Fatal(err)
		}
		if _, err := repo.Get(ctx, "res-g8b"); !errors.Is(err, ErrCanonicalMismatch) {
			t.Fatalf("Get with tampered event facts: %v", err)
		}
	})
}

// Gap 9: a transition callback cannot rewrite immutable fields, and
// the record a caller receives is the committed row, not the
// callback's working copy.
func TestAdmissionGapImmutableMutationAndCommittedView(t *testing.T) {
	ctx := context.Background()
	repo := NewCenterAdmissionRepo(newAdmissionDB(t, "center"))
	if _, err := repo.Create(ctx, centerRec("res-g9", "ord-g9", "user-g9"), firstEvent()); err != nil {
		t.Fatal(err)
	}
	ev := laterEvent("ev-g9-2", "transition", fixtureNow+60)
	if _, err := repo.Transition(ctx, "res-g9", 1, ev, func(rec *AdmissionRecord) error {
		rec.OperatorID = "op_other"
		return nil
	}); !errors.Is(err, ErrImmutableField) {
		t.Fatalf("operator rewrite: %v", err)
	}
	if _, err := repo.Transition(ctx, "res-g9", 1, ev, func(rec *AdmissionRecord) error {
		rec.BindingRevision = 999
		return nil
	}); !errors.Is(err, ErrImmutableField) {
		t.Fatalf("binding revision rewrite: %v", err)
	}
	out, err := repo.Transition(ctx, "res-g9", 1, ev, func(rec *AdmissionRecord) error {
		rec.State = "creating"
		rec.ProviderSeen = 1
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	back, err := repo.Get(ctx, "res-g9")
	if err != nil {
		t.Fatal(err)
	}
	if out.OperatorID != back.OperatorID || out.State != back.State ||
		out.Version != back.Version || out.ProviderSeen != back.ProviderSeen ||
		out.Updated != back.Updated || out.BindingRevision != back.BindingRevision {
		t.Fatalf("returned view disagrees with the committed row:\nout=%+v\nback=%+v", out, back)
	}
	if back.OperatorID != "op-fixture" || back.Version != 2 {
		t.Fatalf("committed row wrong after legal transition: %+v", back)
	}
}

// Gap 10: a panicking transition callback is converted into an error
// and rolled back; the pooled connection is not left inside BEGIN.
func TestAdmissionGapCallbackPanicCleanup(t *testing.T) {
	ctx := context.Background()
	repo := NewCenterAdmissionRepo(newAdmissionDB(t, "center"))
	if _, err := repo.Create(ctx, centerRec("res-g10", "ord-g10", "user-g10"), firstEvent()); err != nil {
		t.Fatal(err)
	}
	ev := laterEvent("ev-g10-2", "transition", fixtureNow+60)
	if _, err := repo.Transition(ctx, "res-g10", 1, ev, func(rec *AdmissionRecord) error {
		panic("synthetic callback panic")
	}); err == nil {
		t.Fatal("callback panic was swallowed without an error")
	}
	back, err := repo.Get(ctx, "res-g10")
	if err != nil {
		t.Fatal(err)
	}
	if back.Version != 1 || back.State != "reserved" {
		t.Fatalf("panic left residue: %+v", back)
	}
	if _, err := repo.Create(ctx, centerRec("res-g10b", "ord-g10b", "user-g10b"), firstEventFor("ev-g10b-1")); err != nil {
		t.Fatalf("write after panic failed (dangling transaction?): %v", err)
	}
}
