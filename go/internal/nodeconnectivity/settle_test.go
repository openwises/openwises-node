package connectivity

import "testing"

func TestReporterSettleWait(t *testing.T) {
	r := &NetworkReporter{}
	if w := r.SettleWait(1000); w != 0 {
		t.Fatalf("before any report: %v", w)
	}
	r.State = "pending" // consent or connector refused
	for i, want := range []float64{15, 30, 60, 60} {
		if w := r.SettleWait(1000 + float64(i)); w != want {
			t.Fatalf("try %d: %v want %v", i, w, want)
		}
	}
	if w := r.SettleWait(1000 + 901); w != 0 {
		t.Fatalf("after 15 min: %v", w)
	}
	r2 := &NetworkReporter{State: "pending"}
	r2.SettleWait(0)
	r2.State = "connector_started"
	if w := r2.SettleWait(10); w != 0 {
		t.Fatal("running connector still fast")
	}
	r2.State = "pending" // later trouble: normal interval
	if w := r2.SettleWait(20); w != 0 {
		t.Fatal("settled node back to fast reports")
	}
}
