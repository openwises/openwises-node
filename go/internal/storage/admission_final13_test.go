package storage

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"testing"
)

// FINAL13 regression suite: the eight independently reachable
// failures of the 2026-11-04 independent review (13 leaf cases, 8
// FAIL / 5 controls), each adapted from the frozen probe into the
// repository's own fixture style, plus the positive controls that
// prove the new gates admit legitimate flows. The five controls of
// the original probe (absent-adapter denial, valid synthetic proof,
// deleted history, panic cleanup) are already covered by the gap
// suite; this file pins the eight failures and their positives.

// contractCanon mirrors the probe's canonical JSON production: sorted
// keys, compact separators (Go's encoding/json on a map), for the
// ASCII-only business identifiers used here.
func contractCanon(v map[string]any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return string(b)
}

func contractHash(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func contractRecord() *AdmissionRecord {
	r := &AdmissionRecord{
		ReservationID:     "res_alpha",
		OrderID:           "order_alpha",
		OperatorID:        "operator_alpha",
		InstanceID:        "instance_alpha",
		LocalUserID:       "local_alpha",
		BindingID:         "binding_alpha",
		RawContractHash:   contractHash("contract_alpha"),
		LocalPlanRef:      "plan_alpha",
		PolicyFingerprint: contractHash("policy_alpha"),
		State:             "reserved",
		MerchantProfile:   "profile_alpha",
		Environment:       "test",
		ContextHash:       contractHash("context_alpha"),
		BindingRevision:   1,
	}
	r.ObservationRaw = contractCanon(map[string]any{
		"schema": 1, "kind": "observation",
		"reservation_id": r.ReservationID, "order_id": r.OrderID,
		"instance_id": r.InstanceID, "local_user_id": r.LocalUserID,
		"raw_contract_hash": r.RawContractHash, "at": fixtureNow,
	})
	r.ObservationDigest = realDigest(r.ObservationRaw)
	return r
}

func contractEvent(rec *AdmissionRecord, id, kind, from, to string, version, at, seen int64) AdmissionEvent {
	facts := map[string]any{
		"schema": 1, "kind": kind,
		"reservation_id": rec.ReservationID, "order_id": rec.OrderID,
		"instance_id": rec.InstanceID, "local_user_id": rec.LocalUserID,
		"raw_contract_hash": rec.RawContractHash, "at": at,
		"prior_version": version, "new_version": version + 1, "provider_seen": seen,
	}
	if version == 0 {
		facts["state"] = "reserved"
		facts["observation_digest"] = rec.ObservationDigest
	} else {
		facts["from_state"] = from
		facts["to_state"] = to
	}
	if to == "creating" {
		facts["idempotency_ref"] = rec.OrderID
	}
	raw := contractCanon(facts)
	return AdmissionEvent{EventID: id, Kind: kind, FactsRaw: raw, FactsDigest: realDigest(raw), ActorRef: "actor_alpha", Created: at}
}

func contractCreate(t *testing.T, repo *SQLiteAdmissionRepo, rec *AdmissionRecord) {
	t.Helper()
	if _, err := repo.Create(context.Background(), rec, contractEvent(rec, "ev-f13-create", "observation", "", "", 0, fixtureNow, 0)); err != nil {
		t.Fatalf("FINAL13 setup create: %v", err)
	}
}

// contractSessionVerifier attests exactly one session and one
// closure shape, mirroring the probe's verified source.
type contractSessionVerifier struct{}

func (contractSessionVerifier) VerifySessionRef(_ context.Context, rec *AdmissionRecord, ref string) error {
	if rec.OrderID != "order_alpha" || ref != "cs_verified_alpha" {
		return errors.New("source session mismatch")
	}
	return nil
}

func (contractSessionVerifier) VerifyClosure(_ context.Context, rec *AdmissionRecord, target string, raw []byte) (*ClosureEvidence, error) {
	var f map[string]any
	if json.Unmarshal(raw, &f) != nil || f["provider_ref"] != "cs_verified_alpha" || f["order_id"] != rec.OrderID || target != "fulfilled" {
		return nil, errors.New("source closure mismatch")
	}
	return &ClosureEvidence{Type: "application_receipt", ProviderRef: "cs_verified_alpha", FreshAt: fixtureNow + 240}, nil
}

// dualRefVerifier additionally attests a legitimate rebind, so the
// positive control proves the gate passes real changes.
type dualRefVerifier struct{ contractSessionVerifier }

func (dualRefVerifier) VerifySessionRef(_ context.Context, rec *AdmissionRecord, ref string) error {
	if rec.OrderID != "order_alpha" || (ref != "cs_verified_alpha" && ref != "cs_verified_beta") {
		return errors.New("dual source session mismatch")
	}
	return nil
}

func walkContractToIssued(t *testing.T, repo *SQLiteAdmissionRepo, rec *AdmissionRecord) {
	t.Helper()
	ctx := context.Background()
	contractCreate(t, repo, rec)
	if _, err := repo.Transition(ctx, rec.ReservationID, 1, contractEvent(rec, "ev-f13-creating", "transition", "reserved", "creating", 1, fixtureNow+60, 1), func(x *AdmissionRecord) error {
		x.State = "creating"
		x.ProviderSeen = 1
		return nil
	}); err != nil {
		t.Fatalf("FINAL13 setup creating: %v", err)
	}
	if _, err := repo.Transition(ctx, rec.ReservationID, 2, contractEvent(rec, "ev-f13-issued", "transition", "creating", "issued", 2, fixtureNow+120, 1), func(x *AdmissionRecord) error {
		x.State = "issued"
		x.ProviderSessionRef = strPtr("cs_verified_alpha")
		return nil
	}); err != nil {
		t.Fatalf("FINAL13 setup issued: %v", err)
	}
}

// FAIL 1: a callback that dereferences the stored session pointer
// must not bypass the missing-verifier gate.
func TestAdmissionFinal13PointerAliasSessionRebind(t *testing.T) {
	ctx := context.Background()
	repo := NewCenterAdmissionRepo(newAdmissionDB(t, "center")).WithTerminalEvidenceVerifier(contractSessionVerifier{})
	rec := contractRecord()
	walkContractToIssued(t, repo, rec)
	repo.WithTerminalEvidenceVerifier(nil)
	out, err := repo.Transition(ctx, rec.ReservationID, 3, contractEvent(rec, "ev-f13-pointer", "transition", "issued", "paid_review", 3, fixtureNow+180, 1), func(x *AdmissionRecord) error {
		*x.ProviderSessionRef = "cs_UNVERIFIED_beta"
		x.State = "paid_review"
		return nil
	})
	if !errors.Is(err, ErrEvidenceUnverified) {
		stored := ""
		if out != nil && out.ProviderSessionRef != nil {
			stored = *out.ProviderSessionRef
		}
		t.Fatalf("missing verifier must reject pointer rebind; got error=%v stored_ref=%v", err, stored)
	}
	back, err := repo.Get(ctx, rec.ReservationID)
	if err != nil {
		t.Fatal(err)
	}
	if back.Version != 3 || back.ProviderSessionRef == nil || *back.ProviderSessionRef != "cs_verified_alpha" {
		t.Fatalf("denial must preserve original: %+v", back)
	}
	events, err := repo.ListEvents(ctx, rec.ReservationID)
	if err != nil || len(events) != 3 {
		t.Fatalf("denied transition must leave history at 3 events, got %d %v", len(events), err)
	}
}

// Positive control for FAIL 1: a verifier-attested rebind still works.
func TestAdmissionFinal13PointerRebindAcceptedWithVerifier(t *testing.T) {
	ctx := context.Background()
	repo := NewCenterAdmissionRepo(newAdmissionDB(t, "center")).WithTerminalEvidenceVerifier(dualRefVerifier{})
	rec := contractRecord()
	walkContractToIssued(t, repo, rec)
	out, err := repo.Transition(ctx, rec.ReservationID, 3, contractEvent(rec, "ev-f13-rebind-ok", "transition", "issued", "paid_review", 3, fixtureNow+180, 1), func(x *AdmissionRecord) error {
		*x.ProviderSessionRef = "cs_verified_beta"
		x.State = "paid_review"
		return nil
	})
	if err != nil {
		t.Fatalf("verifier-attested rebind denied: %v", err)
	}
	if out.State != "paid_review" || out.Version != 4 || out.ProviderSessionRef == nil || *out.ProviderSessionRef != "cs_verified_beta" {
		t.Fatalf("attested rebind result: %+v", out)
	}
}

// FAIL 1 (closure pairing): terminal evidence must bind to the
// preimage session, not to a session the callback just wrote through
// a shared pointer.
func TestAdmissionFinal13ClosureProofBindsToPreimageSession(t *testing.T) {
	ctx := context.Background()
	verifier := scriptedVerifier{proof: &ClosureEvidence{Type: "application_receipt", ProviderRef: "cs_attacker", FreshAt: fixtureNow + 240}}
	repo := NewCenterAdmissionRepo(newAdmissionDB(t, "center")).WithTerminalEvidenceVerifier(contractSessionVerifier{})
	rec := contractRecord()
	walkContractToIssued(t, repo, rec)
	// The poison is applied on a DAG-legal terminal edge
	// (applying -> fulfilled) so the denial must come from the
	// evidence binding, not from the DAG.
	if _, err := repo.Transition(ctx, rec.ReservationID, 3, contractEvent(rec, "ev-f13-applying2", "transition", "issued", "applying", 3, fixtureNow+180, 1), func(x *AdmissionRecord) error {
		x.State = "applying"
		return nil
	}); err != nil {
		t.Fatalf("FINAL13 closure setup applying: %v", err)
	}
	repo.WithTerminalEvidenceVerifier(verifier)
	raw := contractCanon(map[string]any{"schema": 1, "kind": "closure", "order_id": rec.OrderID, "reservation_id": rec.ReservationID, "provider_ref": "cs_attacker", "evidence_type": "application_receipt"})
	_, err := repo.Transition(ctx, rec.ReservationID, 4, contractEvent(rec, "ev-f13-poison", "closure", "applying", "fulfilled", 4, fixtureNow+240, 1), func(x *AdmissionRecord) error {
		*x.ProviderSessionRef = "cs_attacker"
		x.State = "fulfilled"
		x.ClosureEvidenceRaw = strPtr(raw)
		x.ClosureEvidenceDigest = strPtr(realDigest(raw))
		return nil
	})
	if !errors.Is(err, ErrEvidenceUnverified) {
		t.Fatalf("proof bound to a callback-rewritten session must be denied, got %v", err)
	}
	back, err := repo.Get(ctx, rec.ReservationID)
	if err != nil {
		t.Fatal(err)
	}
	if back.State != "applying" || back.Version != 4 || back.ProviderSessionRef == nil || *back.ProviderSessionRef != "cs_verified_alpha" {
		t.Fatalf("denied closure must preserve original: %+v", back)
	}
}

// FAILs 2-5: canonical domain validation beyond a matching sha256.
func TestAdmissionFinal13CanonicalDomainValidation(t *testing.T) {
	ctx := context.Background()
	remarshal := func(raw string, mutate func(map[string]any)) (string, string) {
		var f map[string]any
		if err := json.Unmarshal([]byte(raw), &f); err != nil {
			t.Fatal(err)
		}
		mutate(f)
		out := contractCanon(f)
		return out, realDigest(out)
	}
	t.Run("invalid json observation", func(t *testing.T) {
		repo := NewCenterAdmissionRepo(newAdmissionDB(t, "center"))
		rec := contractRecord()
		rec.ObservationRaw = "not JSON"
		rec.ObservationDigest = realDigest("not JSON")
		if _, err := repo.Create(ctx, rec, contractEvent(rec, "ev-f13-badjson", "observation", "", "", 0, fixtureNow, 0)); err == nil {
			t.Fatal("invalid JSON observation accepted despite correct SHA")
		}
	})
	t.Run("noncanonical whitespace", func(t *testing.T) {
		repo := NewCenterAdmissionRepo(newAdmissionDB(t, "center"))
		rec := contractRecord()
		rec.ObservationRaw += " "
		rec.ObservationDigest = realDigest(rec.ObservationRaw)
		if _, err := repo.Create(ctx, rec, contractEvent(rec, "ev-f13-space", "observation", "", "", 0, fixtureNow, 0)); err == nil {
			t.Fatal("noncanonical observation accepted despite correct SHA")
		}
	})
	t.Run("fact wrong order", func(t *testing.T) {
		repo := NewCenterAdmissionRepo(newAdmissionDB(t, "center"))
		rec := contractRecord()
		ev := contractEvent(rec, "ev-f13-order", "observation", "", "", 0, fixtureNow, 0)
		ev.FactsRaw, ev.FactsDigest = remarshal(ev.FactsRaw, func(f map[string]any) { f["order_id"] = "other_order" })
		if _, err := repo.Create(ctx, rec, ev); err == nil {
			t.Fatal("first facts naming another order accepted despite correct SHA")
		}
	})
	t.Run("fact wrong kind", func(t *testing.T) {
		repo := NewCenterAdmissionRepo(newAdmissionDB(t, "center"))
		rec := contractRecord()
		ev := contractEvent(rec, "ev-f13-kind", "observation", "", "", 0, fixtureNow, 0)
		ev.FactsRaw, ev.FactsDigest = remarshal(ev.FactsRaw, func(f map[string]any) { f["kind"] = "transition" })
		if _, err := repo.Create(ctx, rec, ev); err == nil {
			t.Fatal("first facts claiming transition kind accepted despite correct SHA")
		}
	})
	t.Run("valid contract bytes accepted", func(t *testing.T) {
		repo := NewCenterAdmissionRepo(newAdmissionDB(t, "center"))
		rec := contractRecord()
		out, err := repo.Create(ctx, rec, contractEvent(rec, "ev-f13-valid", "observation", "", "", 0, fixtureNow, 0))
		if err != nil {
			t.Fatalf("valid contract bytes rejected: %v", err)
		}
		if out.Version != 1 || out.State != "reserved" {
			t.Fatalf("valid create result: %+v", out)
		}
	})
}

// FAIL 6: the active DAG may not skip the persisted creating state,
// and a contract-shaped creating step must carry its idempotency ref.
func TestAdmissionFinal13TransitionDAG(t *testing.T) {
	ctx := context.Background()
	t.Run("reserved to applying denied", func(t *testing.T) {
		repo := NewCenterAdmissionRepo(newAdmissionDB(t, "center"))
		rec := contractRecord()
		contractCreate(t, repo, rec)
		if _, err := repo.Transition(ctx, rec.ReservationID, 1, contractEvent(rec, "ev-f13-skip", "transition", "reserved", "applying", 1, fixtureNow+60, 1), func(x *AdmissionRecord) error {
			x.State = "applying"
			x.ProviderSeen = 1
			return nil
		}); !errors.Is(err, ErrTransitionDenied) {
			t.Fatalf("reserved->applying skip must be denied, got %v", err)
		}
		back, err := repo.Get(ctx, rec.ReservationID)
		if err != nil {
			t.Fatal(err)
		}
		if back.Version != 1 || back.State != "reserved" {
			t.Fatalf("denied skip changed the record: %+v", back)
		}
	})
	t.Run("creating without idempotency ref denied", func(t *testing.T) {
		repo := NewCenterAdmissionRepo(newAdmissionDB(t, "center"))
		rec := contractRecord()
		contractCreate(t, repo, rec)
		ev := contractEvent(rec, "ev-f13-noidem", "transition", "reserved", "creating", 1, fixtureNow+60, 1)
		var f map[string]any
		if err := json.Unmarshal([]byte(ev.FactsRaw), &f); err != nil {
			t.Fatal(err)
		}
		delete(f, "idempotency_ref")
		ev.FactsRaw = contractCanon(f)
		ev.FactsDigest = realDigest(ev.FactsRaw)
		if _, err := repo.Transition(ctx, rec.ReservationID, 1, ev, func(x *AdmissionRecord) error {
			x.State = "creating"
			x.ProviderSeen = 1
			return nil
		}); !errors.Is(err, ErrTransitionDenied) {
			t.Fatalf("creating step without idempotency ref must be denied, got %v", err)
		}
	})
	t.Run("contract DAG walk succeeds", func(t *testing.T) {
		repo := NewCenterAdmissionRepo(newAdmissionDB(t, "center")).WithTerminalEvidenceVerifier(contractSessionVerifier{})
		rec := contractRecord()
		walkContractToIssued(t, repo, rec)
		out, err := repo.Transition(ctx, rec.ReservationID, 3, contractEvent(rec, "ev-f13-applying", "transition", "issued", "applying", 3, fixtureNow+180, 1), func(x *AdmissionRecord) error {
			x.State = "applying"
			return nil
		})
		if err != nil {
			t.Fatalf("contract DAG walk denied: %v", err)
		}
		if out.State != "applying" || out.Version != 4 {
			t.Fatalf("DAG walk result: %+v", out)
		}
	})
	t.Run("reserved to held_review is a contract edge", func(t *testing.T) {
		repo := NewCenterAdmissionRepo(newAdmissionDB(t, "center"))
		rec := contractRecord()
		contractCreate(t, repo, rec)
		out, err := repo.Transition(ctx, rec.ReservationID, 1, contractEvent(rec, "ev-f13-held", "transition", "reserved", "held_review", 1, fixtureNow+60, 0), func(x *AdmissionRecord) error {
			x.State = "held_review"
			return nil
		})
		if err != nil {
			t.Fatalf("reserved->held_review denied: %v", err)
		}
		if out.State != "held_review" || out.Version != 2 {
			t.Fatalf("held_review result: %+v", out)
		}
	})
}

// FAIL 7: reads must reconstruct state (and provider_seen) from the
// event facts, not merely count events and match digests.
func TestAdmissionFinal13HistoryStateReconstruction(t *testing.T) {
	ctx := context.Background()
	t.Run("state contradiction detected", func(t *testing.T) {
		db := newAdmissionDB(t, "center")
		repo := NewCenterAdmissionRepo(db)
		rec := contractRecord()
		contractCreate(t, repo, rec)
		if _, err := db.Exec("UPDATE operator_admissions SET state='held_review' WHERE reservation_id=?", rec.ReservationID); err != nil {
			t.Fatal(err)
		}
		if _, err := repo.Get(ctx, rec.ReservationID); !errors.Is(err, ErrHistoryBroken) {
			t.Fatalf("read must detect state contradicting the event chain, got %v", err)
		}
		if _, err := repo.ListEvents(ctx, rec.ReservationID); !errors.Is(err, ErrHistoryBroken) {
			t.Fatalf("list must detect state contradicting the event chain, got %v", err)
		}
	})
	t.Run("provider_seen contradiction detected", func(t *testing.T) {
		db := newAdmissionDB(t, "center")
		repo := NewCenterAdmissionRepo(db)
		rec := contractRecord()
		contractCreate(t, repo, rec)
		// held_review is the state the DDL leaves unconstrained on
		// provider_seen, so the corruption is representable there:
		// facts say seen 0, the row is rewritten to 1.
		if _, err := repo.Transition(ctx, rec.ReservationID, 1, contractEvent(rec, "ev-f13-held2", "transition", "reserved", "held_review", 1, fixtureNow+60, 0), func(x *AdmissionRecord) error {
			x.State = "held_review"
			return nil
		}); err != nil {
			t.Fatalf("FINAL13 seen setup held_review: %v", err)
		}
		if _, err := db.Exec("UPDATE operator_admissions SET provider_seen=1 WHERE reservation_id=?", rec.ReservationID); err != nil {
			t.Fatal(err)
		}
		if _, err := repo.Get(ctx, rec.ReservationID); !errors.Is(err, ErrHistoryBroken) {
			t.Fatalf("read must detect provider_seen contradicting the event chain, got %v", err)
		}
	})
	t.Run("untouched record reads fine", func(t *testing.T) {
		repo := NewCenterAdmissionRepo(newAdmissionDB(t, "center"))
		rec := contractRecord()
		contractCreate(t, repo, rec)
		back, err := repo.Get(ctx, rec.ReservationID)
		if err != nil || back.State != "reserved" || back.Version != 1 {
			t.Fatalf("untouched read failed: %+v %v", back, err)
		}
	})
}

// FAIL 8: the whole-database pin must hold on reads, not only on
// fresh creates, for legacy mixed-instance data.
func TestAdmissionFinal13MixedDatabaseReadPin(t *testing.T) {
	ctx := context.Background()
	db := newAdmissionDB(t, "instance")
	repo := NewLocalAdmissionRepo(db, "instance_alpha", staticResolver{"local_alpha": "native_alpha"})
	rec := localRec("instance_alpha", "local_alpha", "res_f13", "ord_f13")
	if _, err := repo.Create(ctx, rec, firstEventFor("ev-f13-mixed")); err != nil {
		t.Fatalf("FINAL13 mixed setup create: %v", err)
	}
	_, err := db.Exec(`INSERT INTO operator_local_admissions(reservation_id,native_user_id,order_id,operator_id,instance_id,local_user_id,binding_id,raw_contract_hash,observation_raw,observation_digest,policy_generation,gateway_writer_owner,state,binding_revision,version,provider_seen,created,updated) SELECT 'res_beta','native_beta','order_beta','operator_beta','instance_beta','local_beta','binding_beta',raw_contract_hash,observation_raw,observation_digest,policy_generation,gateway_writer_owner,state,binding_revision,version,provider_seen,created,updated FROM operator_local_admissions WHERE reservation_id=?`, rec.ReservationID)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := repo.Get(ctx, rec.ReservationID); !errors.Is(err, ErrPinnedInstance) {
		t.Fatalf("Get must reject whole mixed DB, got record=%v error=%v", out != nil, err)
	}
	if out, err := repo.ListEvents(ctx, rec.ReservationID); !errors.Is(err, ErrPinnedInstance) {
		t.Fatalf("ListEvents must reject whole mixed DB, got count=%d error=%v", len(out), err)
	}
}
