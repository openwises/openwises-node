package instanceweb

import (
	"fmt"
	"strings"
	"testing"
)

// The pilot landing listed "3 Seats, 1 Seat, 2 Seats" (offer id order).
func TestSortOffersBySeats(t *testing.T) {
	o := func(id, amount int64, name, en, zh string) map[string]any {
		return map[string]any{"id": id, "amount": amount, "name": name, "name_en": en, "name_zh": zh}
	}
	offers := []map[string]any{
		o(1, 6750, "3席位", "3 Seats", "3席位"),
		o(2, 2250, "1席位", "1 Seat", "1席位"),
		o(3, 4500, "2席位", "2 Seats", "2席位"),
		o(4, 9900, "Enterprise", "", ""),
		o(5, 1900, "Team 2 seats yearly", "", ""),
		o(6, 4500, "2 seats", "", ""),
		o(7, 100, "Starter", "", ""),
		o(8, 9000, "Pro 2026", "10 Seats", ""),
	}
	sortOffersBySeats(offers)
	var got []string
	for _, x := range offers {
		got = append(got, fmt.Sprint(x["id"]))
	}
	// 1 seat; 2 seats by price (19.00, 45.00 id 3, 45.00 id 6); 3; 10 (name_en);
	// then no seat count by price.
	if want := "2 5 3 6 1 8 7 4"; strings.Join(got, " ") != want {
		t.Fatalf("order %v, want %s", got, want)
	}
}
