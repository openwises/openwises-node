package directory

import "testing"

func TestSeatFigure(t *testing.T) {
	// Hanoi 11-22: node reports 3 left, 3 in use of 4, nothing on sale.
	row := SiteRow{Left: 3, LeftKnown: true, LeftSet: true, UseUsed: 3, UseCap: 4, UseKnown: true, NoSale: true}
	if free, open, used, c, known := SeatFigure(row); free != 0 || open || used != 3 || c != 4 || !known {
		t.Fatalf("hanoi: %d %v %d %d %v", free, open, used, c, known)
	}
	if s := seatSpan(row, false); s != `<span class="node-seats full">已用 3 / 共 4 席 · 暂无空席</span>` {
		t.Fatal(s)
	}
	// On sale: free never above capacity − used, even if the node reports more.
	row.NoSale = false
	if free, open, _, _, _ := SeatFigure(row); free != 1 || !open {
		t.Fatalf("on sale: %d %v", free, open)
	}
	// No use figure: the old reported figure.
	if free, open, _, _, known := SeatFigure(SiteRow{Left: 2, LeftKnown: true, LeftSet: true}); free != 2 || !open || known {
		t.Fatal("fallback")
	}
}

func TestTestAccountEmail(t *testing.T) {
	for e, want := range map[string]bool{"smoke-1166f9f7@example.com": true, "e2e-node@example.com": true, "hello@openwises.com": false, "smoke@example.org": false} {
		if TestAccountEmail(e) != want {
			t.Fatal(e)
		}
	}
}
