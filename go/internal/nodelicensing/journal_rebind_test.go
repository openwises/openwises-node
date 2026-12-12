package licensing

import (
	"os"
	"path/filepath"
	"testing"
)

func TestJournalMoveBinding(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "j")
	os.Mkdir(dir, 0o700)
	j, err := NewStateJournal(filepath.Join(dir, "heartbeat.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	st := &HeartbeatState{LicenseID: rbOld.LicenseID, InstanceID: rbOld.InstanceID, Revision: 3, LastSuccessAt: 10, MaxSeenAt: 20,
		ChallengeID: "c", Sequence: 7, ReceiptID: "r-1"}
	receipt := "old-receipt"
	if err := j.withTx(true, func(tx txOps) error { return j.writeState(tx, &rbOld, st, &receipt) }); err != nil {
		t.Fatal(err)
	}
	if err := j.MoveBinding(&rbOld, &rbNew, 4); err != nil {
		t.Fatal(err)
	}
	if old, _ := j.Load(&rbOld); old != nil {
		t.Fatal("old row kept")
	}
	moved, err := j.Load(&rbNew)
	if err != nil || moved == nil || moved.Sequence != 7 || moved.ReceiptID != "r-1" || moved.Revision != 4 {
		t.Fatalf("moved %+v %v", moved, err)
	}
	// idempotent (crash after the move)
	if err := j.MoveBinding(&rbOld, &rbNew, 4); err != nil {
		t.Fatal(err)
	}
	if rev, _ := j.LastRevision(&rbNew); rev != 4 {
		t.Fatalf("revision %d", rev)
	}
}
