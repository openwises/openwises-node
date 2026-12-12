package nodeplace

import (
	"context"
	"testing"
)

// 2026-11-28: #56 (a VM in Asia behind a transparent egress) reported
// 0 and 1 ms to the German probes: a local proxy answered. Medians below
// MinPlausibleMs are no data: no suggestion, no admin hint, not listed by
// LatencyOf or StoredLatency.
func TestImplausibleLatencyIsNoData(t *testing.T) {
	low := []RTT{{ProbeID: "c-de-1", MedianMs: 0, Samples: 5}, {ProbeID: "r-de-1", MedianMs: 1, Samples: 5}}
	if s, ok := Suggest(Cities(), low); ok {
		t.Fatalf("0/1 ms gave a suggestion: %+v", s)
	}
	if s, ok := Suggest(CitiesOf("DE"), low); ok {
		t.Fatalf("0/1 ms gave a German suggestion: %+v", s)
	}
	if _, bad := Contradicts(cityFor("vn-hanoi"), []LatencySample{{ProbeID: "c-de-1", ProbeCity: "de-frankfurt", RTTms: 0, Samples: 5}, {ProbeID: "r-de-1", ProbeCity: "de-frankfurt", RTTms: 1, Samples: 5}}); bad {
		t.Fatal("0/1 ms contradicted a Hanoi node")
	}
	if PlausibleRTT(2) || !PlausibleRTT(3) || !PlausibleRTT(240) {
		t.Fatal("plausibility bound")
	}
	db, ctx := openDB(t), context.Background()
	if _, err := db.Exec(`INSERT INTO node_latency VALUES('i9','c-de-1',0,5,100),('i9','r-de-1',1,5,100),('i8','c-de-1',240,5,100)`); err != nil {
		t.Fatal(err)
	}
	if got := LatencyOf(ctx, db, "i9", 200); len(got) != 0 {
		t.Fatalf("LatencyOf kept implausible rows: %+v", got)
	}
	st := StoredLatency(ctx, db, 200)
	if len(st["i9"]) != 0 || len(st["i8"]) != 1 {
		t.Fatalf("StoredLatency %+v", st)
	}
	// A real Asia-like RTT still works with the model.
	if got := LatencyOf(ctx, db, "i8", 200); len(got) != 1 || got[0].MedianMs != 240 {
		t.Fatalf("plausible row dropped: %+v", got)
	}
}
