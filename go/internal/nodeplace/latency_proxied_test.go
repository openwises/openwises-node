package nodeplace

import (
	"context"
	"testing"
)

// Node 1.0.21 wire field "proxied" (optional, only true): accepted next
// to the three exact keys, anything else still drops the report. Proxied
// rows are never used for the suggestion or a contradiction hint; the
// admin page lists them (AdminLatency).
func TestLatencyProxiedFlag(t *testing.T) {
	got, ok := ParseLatency(wire(t, `[{"probe":"c-de-1","median_ms":1450,"samples":5,"proxied":true},{"probe":"r-de-1","median_ms":38,"samples":5}]`))
	if !ok || len(got) != 2 || !got[0].Proxied || got[1].Proxied {
		t.Fatalf("proxied report %+v %v", got, ok)
	}
	for _, bad := range []string{
		`[{"probe":"c-de-1","median_ms":38,"samples":5,"proxied":false}]`,
		`[{"probe":"c-de-1","median_ms":38,"samples":5,"proxied":"yes"}]`,
		`[{"probe":"c-de-1","median_ms":38,"samples":5,"via":true}]`,
		`[{"probe":"c-de-1","median_ms":38,"samples":5,"proxied":true,"x":1}]`,
	} {
		if _, ok := ParseLatency(wire(t, bad)); ok {
			t.Fatalf("accepted %s", bad)
		}
	}
	db, ctx := openDB(t), context.Background()
	for _, q := range []string{
		LatencyProxiedSchema,
		`INSERT INTO node_latency VALUES('i1','c-de-1',240,5,100),('i1','r-de-1',245,5,100)`,
		`INSERT INTO node_latency_proxied VALUES('i1','c-de-1',100)`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	if got := LatencyOf(ctx, db, "i1", 200); len(got) != 1 || got[0].ProbeID != "r-de-1" {
		t.Fatalf("LatencyOf kept a proxied row: %+v", got)
	}
	st := StoredLatency(ctx, db, 200)["i1"]
	if len(st) != 2 || !st[0].Proxied || st[1].Proxied {
		t.Fatalf("StoredLatency flags %+v", st)
	}
	if _, bad := Contradicts(cityFor("de-frankfurt"), []LatencySample{{ProbeID: "c-de-1", ProbeCity: "de-frankfurt", RTTms: 900, Samples: 5, Proxied: true}}); bad {
		t.Fatal("a proxied sample contradicted the city")
	}
	adm := AdminLatency(ctx, db, "i1", 200)
	if len(adm) != 2 || !adm[0].Proxied || adm[1].Proxied || !adm[0].Plausible {
		t.Fatalf("AdminLatency %+v", adm)
	}
}
