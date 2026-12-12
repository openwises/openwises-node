package storage

import (
	"context"
	"fmt"
	"os"
	"reflect"
	"sync/atomic"
	"testing"
)

var echoChecked atomic.Int64

// TestMain arms echoCheck for the whole package: every Create and
// Transition reads its row back as the repository used to and fails if
// the rebuilt committed view differs in any field.
func TestMain(m *testing.M) {
	echoCheck = func(ctx context.Context, r *SQLiteAdmissionRepo, q queryer, echoed *AdmissionRecord) error {
		if os.Getenv("OPENWISES_PERF_GATE") == "1" {
			return nil // the perf gate measures the production path
		}
		read, err := r.loadBy(ctx, q, "reservation_id = ?", echoed.ReservationID)
		if err != nil {
			return err
		}
		if !reflect.DeepEqual(read, echoed) {
			return fmt.Errorf("storage: echoed committed view differs from the stored row:\n read %+v\n echo %+v", read, echoed)
		}
		echoChecked.Add(1)
		return nil
	}
	os.Exit(m.Run())
}

func TestEchoCheckArmed(t *testing.T) {
	repo := NewCenterAdmissionRepo(newAdmissionDB(t, "center"))
	if _, err := repo.Create(context.Background(), centerRecord(), firstEvent()); err != nil {
		t.Fatal(err)
	}
	if echoChecked.Load() == 0 {
		t.Fatal("echo check did not run")
	}
}
