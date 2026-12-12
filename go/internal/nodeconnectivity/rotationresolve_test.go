package connectivity

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// Persist safety: an older in-memory record never overwrites a newer
// stored one; the file stays private (0600, private parent) and the
// record bytes keep their format.
func TestWriteRefusesOlderRecord(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	now := 2000000000.0
	creds, err := NewAgentCredentials(filepath.Join(dir, "credentials.json"),
		testOrigin, testSiteID, testBinding(), func() float64 { return now })
	if err != nil {
		t.Fatal(err)
	}
	if _, err := creds.Initialize(); err != nil {
		t.Fatal(err)
	}
	old, err := creds.Read()
	if err != nil {
		t.Fatal(err)
	}
	now += 5
	setRecord(t, creds, func(rec *Record) { rec.Set("phase", "ready") })
	now += 5
	old.Set("phase", "rotating")
	if err := creds.Locked(func() error { return creds.Write(old) }); !errors.Is(err, ErrStaleCredentialWrite) {
		t.Fatalf("older record written: %v", err)
	}
	cur := readRecord(t, creds)
	if p, _ := cur.Str("phase"); p != "ready" {
		t.Fatalf("stored record replaced: %s", p)
	}
	if cur.Has("write_seq") {
		t.Fatal("record format must stay unchanged")
	}
	st, err := os.Stat(creds.Path)
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v %v", st.Mode(), err)
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if filepath.Ext(e.Name()) != ".json" && e.Name() != "credentials.json.lock" {
			t.Fatalf("leftover file %s", e.Name())
		}
	}
}

// Eligibility of the persisted chain point.
func TestResolveEligible(t *testing.T) {
	creds := newTestCreds(t)
	rec := readRecord(t, creds)
	if ok, p, _ := creds.resolveEligible(rec); ok || p.why != "phase" {
		t.Fatalf("new record: %v %+v", ok, p)
	}
	rec.Set("phase", "exchanging")
	if ok, p, _ := creds.resolveEligible(rec); !ok || p.refresh != "" || p.rotationID != "" {
		t.Fatalf("exchanging: %v %+v", ok, p)
	}
	rec.Set("phase", "rotating")
	if ok, p, _ := creds.resolveEligible(rec); ok || p.why != "no_refresh" {
		t.Fatalf("rotating without refresh: %v %+v", ok, p)
	}
	rec.Set("refresh", "wi_rt_old")
	if ok, p, _ := creds.resolveEligible(rec); !ok || p.why != "legacy_rotating" || p.refresh != "wi_rt_old" {
		t.Fatalf("legacy: %v %+v", ok, p)
	}
	rot, err := creds.BeginRotation(rec)
	if err != nil {
		t.Fatal(err)
	}
	if ok, p, _ := creds.resolveEligible(rec); ok || p.why != "rotation_window_open" {
		t.Fatalf("open window belongs to the scheduler: %v %+v", ok, p)
	}
	rot.Failed = RotationFailWindowClosed
	rec.Set("rot", rot.record())
	if ok, p, _ := creds.resolveEligible(rec); !ok || p.rotationID != rot.ID || p.why != "rotation_failed" {
		t.Fatalf("failed rot: %v %+v", ok, p)
	}
}
