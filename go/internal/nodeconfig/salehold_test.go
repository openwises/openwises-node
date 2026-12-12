package nodeconfig

import "testing"

func TestSaleHoldBlocksPlansOnSale(t *testing.T) {
	s := testService(t)
	if _, err := s.DB.Exec(`CREATE TABLE node_sale_hold(instance_id TEXT PRIMARY KEY,reason TEXT NOT NULL,created INTEGER NOT NULL,released_at INTEGER NOT NULL DEFAULT 0,released_by TEXT NOT NULL DEFAULT '')`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB.Exec(`INSERT INTO node_sale_hold(instance_id,reason,created) VALUES('inst-a','test_mode',1)`); err != nil {
		t.Fatal(err)
	}
	p := Plan{Name: "Claude 席位", AICategory: "Claude", Seats: 1, PriceMinor: 2000, Currency: "USD", Period: "month", Enabled: true}
	if err := s.SavePlan("owner", "inst-a", p); err != ErrSaleHold {
		t.Fatalf("on sale while held: %v", err)
	}
	p.Enabled = false
	if err := s.SavePlan("owner", "inst-a", p); err != nil {
		t.Fatalf("draft while held: %v", err)
	}
	st, _ := s.Load("owner", "inst-a")
	ref := st.Plans[len(st.Plans)-1].Ref
	if err := s.SetEnabled("owner", "inst-a", ref, true); err != ErrSaleHold {
		t.Fatalf("enable while held: %v", err)
	}
	if _, err := s.DB.Exec(`UPDATE node_sale_hold SET released_at=5 WHERE instance_id='inst-a'`); err != nil {
		t.Fatal(err)
	}
	if err := s.SetEnabled("owner", "inst-a", ref, true); err != nil {
		t.Fatalf("enable after release: %v", err)
	}
}
