package directory

import (
	"strings"
	"testing"
)

func TestCardOrder(t *testing.T) {
	rows := []SiteRow{
		{Domain: "z.example", Country: "ZZ"}, // unlocated
		{Domain: "de.example", Country: "DE", City: "Berlin"},
		{Domain: "vn-b.example", Country: "VN", City: "河内"},
		{Domain: "vn-a.example", Country: "VN", City: "河内"},
		{Domain: "vn-c.example", Country: "VN", City: "岘港"},
		{Domain: "jp.example", Country: "JP", City: "东京"},
		{Domain: "us.example", Country: "US", City: "Seattle"},
		{Domain: "a.example", Country: ""}, // unlocated
	}
	var got []string
	for _, r := range CardOrder(rows, true) {
		got = append(got, r.Domain)
	}
	// AS (Japan < Vietnam; 河内 has 2 nodes before 岘港), NA, EU, then
	// unlocated by domain.
	want := "jp.example,vn-a.example,vn-b.example,vn-c.example,us.example,de.example,a.example,z.example"
	if strings.Join(got, ",") != want {
		t.Fatalf("order %v", got)
	}
	if CardContinent(rows[0]) != "ZZ" || CardContinent(rows[1]) != "EU" || CardContinent(SiteRow{Country: "ZZ", City: "某地"}) != "OT" {
		t.Fatal("continent")
	}
}

func TestCardStatusMatchesChip(t *testing.T) {
	on, off := NodeLive{Online: true, LastSeen: 1}, NodeLive{LastSeen: 1}
	open := SiteRow{Domain: "a", LeftSet: true, LeftKnown: true, Left: 2}
	full := SiteRow{Domain: "b", LeftSet: true, LeftKnown: true, Left: 2, UseKnown: true, UseUsed: 4, UseCap: 4}
	noInv := SiteRow{Domain: "c", LeftSet: true}
	noSale := SiteRow{Domain: "d", LeftSet: true, LeftKnown: true, NoSale: true, UseKnown: true, UseCap: 4}
	for _, c := range []struct {
		row  SiteRow
		live NodeLive
		want string
	}{{open, on, CardOnline}, {full, on, CardFull}, {noInv, on, CardFull}, {noSale, on, CardFull}, {open, off, CardOffline}, {full, NodeLive{}, CardOffline}} {
		if got := CardStatus(c.row, c.live); got != c.want {
			t.Fatalf("%s: %s, want %s", c.row.Domain, got, c.want)
		}
		if c.live.Online && (c.want == CardFull) != strings.Contains(seatSpan(c.row, false), "暂无空席") {
			t.Fatalf("%s: chip and status disagree", c.row.Domain)
		}
	}
}
