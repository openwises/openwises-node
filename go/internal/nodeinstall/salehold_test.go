package nodeinstall

import "testing"

func TestPilotCodePutsNodeOnSaleHold(t *testing.T) {
	s, _, _ := newService(t)
	code, _, err := s.Issue("alice")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.MarkPilotCode(code, "test_mode"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Exchange(code, iid); err != nil {
		t.Fatal(err)
	}
	if !SaleHeld(s.DB, iid) {
		t.Fatal("pilot node not on hold")
	}
	var reason string
	_ = s.DB.QueryRow(`SELECT reason FROM node_sale_hold WHERE instance_id=?`, iid).Scan(&reason)
	if reason != "test_mode" {
		t.Fatal(reason)
	}
	// A normal code: no hold.
	other := "1b1c2d3e-4f50-4617-8899-aabbccddeeff"
	code2, _, err := s.Issue("alice")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Exchange(code2, other); err != nil {
		t.Fatal(err)
	}
	if SaleHeld(s.DB, other) {
		t.Fatal("normal node held")
	}
}
