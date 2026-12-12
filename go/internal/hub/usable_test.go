package hub

import "testing"

// TestUsableAfterMove: a delivery recorded for the pre-move name does not
// count as usable for the moved name (the scheduler must re-issue it).
func TestUsableStrictAfterMove(t *testing.T) {
	if usableMatch(1, "nxx04174881186178c608578f7222feaf33.openwises.com", "ows04174881186178c608578f7222feaf33.openwises.com") {
		t.Fatal("pre-move delivery treated as usable")
	}
	if !usableMatch(1, "ows04174881186178c608578f7222feaf33.openwises.com", "ows04174881186178c608578f7222feaf33.openwises.com") {
		t.Fatal("current delivery not usable")
	}
}
