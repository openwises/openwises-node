package directory

import (
	"strings"
	"testing"
)

// The shown used figure never exceeds the total (2026-11-28: Hanoi #3
// showed 「已用 5 / 共 4」).
func TestSeatUsedNeverAboveTotal(t *testing.T) {
	row := SiteRow{UseUsed: 5, UseCap: 4, UseKnown: true, LeftSet: true, LeftKnown: true}
	_, open, used, capacity, known := SeatFigure(row)
	if open || used != 4 || capacity != 4 || !known {
		t.Fatalf("figure open=%v used=%d cap=%d known=%v", open, used, capacity, known)
	}
	if s := seatSpan(row, false); !strings.Contains(s, "已用 4 / 共 4 席") || strings.Contains(s, "已用 5") {
		t.Fatalf("zh %s", s)
	}
	if s := seatSpan(row, true); !strings.Contains(s, "4 of 4 seats in use") {
		t.Fatalf("en %s", s)
	}
}
