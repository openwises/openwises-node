package instanceweb

// Assign-only plans (centre 87 / node 1.0.27): price 0 + assign_only, never
// on sale, apply cleanly and are published to the centre (manual seats need
// the offer) with price 0; the old wire rules still hold otherwise.

import (
	"context"
	"testing"
)

func TestApplyAssignOnlyPlan(t *testing.T) {
	a := nodeApp(t)
	ctx := context.Background()
	setPlanVisibility(t, a, "entrance")
	plan := `{"ref":"np_00000000000000b1","plan_id":0,"name":"手动份额 A","ai_category":"Codex","seats":1,"price_minor":0,"currency":"USD","period":"month","enabled":false,"assign_only":true,"limits":{"codex":{"week":"20"}}}`
	writeNodeDoc(t, a, nodeDoc(7, plan))
	if applied, err := a.ApplyNodeConfig(ctx); err != nil || !applied {
		t.Fatalf("apply: %v %v", applied, err)
	}
	snap, err := a.PublicOffersSnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, o := range snap.Offers {
		if o.Name == "手动份额 A" {
			found = true
			if o.PriceMinor != 0 || o.Enabled {
				t.Fatalf("published offer: %+v", o)
			}
		}
	}
	if !found {
		t.Fatalf("assign-only offer not published: %+v", snap.Offers)
	}
	// still refused: price 0 on sale, price 0 without assign_only, assign_only with a price
	for i, bad := range []string{
		`{"ref":"np_00000000000000b2","plan_id":0,"name":"x","ai_category":"","seats":1,"price_minor":0,"currency":"USD","period":"month","enabled":true,"assign_only":true,"limits":{}}`,
		`{"ref":"np_00000000000000b3","plan_id":0,"name":"y","ai_category":"","seats":1,"price_minor":0,"currency":"USD","period":"month","enabled":false,"limits":{}}`,
		`{"ref":"np_00000000000000b4","plan_id":0,"name":"z","ai_category":"","seats":1,"price_minor":500,"currency":"USD","period":"month","enabled":false,"assign_only":true,"limits":{}}`,
	} {
		writeNodeDoc(t, a, nodeDoc(int64(8+i), bad))
		if applied, err := a.ApplyNodeConfig(ctx); err == nil || applied {
			t.Fatalf("case %d applied: %v %v", i, applied, err)
		}
	}
}
