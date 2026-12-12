package nodealerts

import (
	"context"
	"testing"

	"openwises/platform/internal/nodeplace"
)

// -18 rule 4: a location hint is an admin alert in 节点告警 only (never in
// the owner's own scan), raised once, and the location stays as it is.
func TestLocationHintAdminOnly(t *testing.T) {
	db := fixture(t)
	node(t, db, "inst-loc", "u1", now-60)
	ctx := context.Background()
	for _, s := range nodeplace.Schema {
		exec(t, db, s)
	}
	exec(t, db, `INSERT INTO node_locations(instance_id,city_id,actor,updated) VALUES('inst-loc','vn-hanoi','owner:u1',1)`)
	near := map[string][]nodeplace.LatencySample{"inst-loc": {{VantageContinent: "EU", RTTms: 3}, {VantageContinent: "EU", RTTms: 4}, {VantageContinent: "EU", RTTms: 5}}}
	for i := 0; i < 2; i++ {
		if _, err := nodeplace.HintPass(ctx, db, near, now); err != nil {
			t.Fatal(err)
		}
	}
	count := func(owner string) int {
		all, err := Scan(db, now, owner)
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, a := range all {
			if a.Kind == KindLocationHint {
				n++
				if a.Detail != "near:EU:4" {
					t.Errorf("detail %q", a.Detail)
				}
			}
		}
		return n
	}
	if n := count(""); n != 1 {
		t.Fatalf("admin scan: %d hints", n)
	}
	if n := count("u1"); n != 0 {
		t.Fatalf("owner scan shows the hint (%d)", n)
	}
	if c, _ := nodeplace.CityOf(ctx, db, "inst-loc"); c.ID != "vn-hanoi" {
		t.Fatal("location changed")
	}
	if en, zh := LocationHintText("near:EU:4"); en == "" || zh == "" {
		t.Fatal("no wording")
	}
	all, _ := Scan(db, now, "")
	for _, a := range all {
		if a.Kind == KindLocationHint {
			if _, ok := FromMap(ToMap(a)); !ok {
				t.Fatal("hint does not survive the wire form")
			}
		}
	}
}
