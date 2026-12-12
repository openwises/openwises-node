package directory

import (
	"encoding/json"
	"strings"
	"testing"
)

// The homepage gives seat holders 「进入」: SeatDomains lists the nodes where
// a customer holds a live seat; nodes carry their country code (no emoji).
func TestSeatDomainsAndHomeCountry(t *testing.T) {
	d, fa := offersDirectory(t)
	now := fa.Now()
	for _, s := range []string{
		`CREATE TABLE IF NOT EXISTS market_buyers(customer_id TEXT,instance_id TEXT,buyer_ref TEXT,created INTEGER)`,
		`CREATE TABLE IF NOT EXISTS seat_subscriptions(seat_ref TEXT,instance_id TEXT,buyer_ref TEXT,status TEXT,period_end INTEGER,revoked_at INTEGER)`,
	} {
		if _, err := fa.DB().Exec(s); err != nil {
			t.Fatal(err)
		}
	}
	mustExec := func(q string, args ...any) {
		if _, err := fa.DB().Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	mustExec(`INSERT INTO market_buyers VALUES('cust-a','inst-vn','b-a',?)`, now)
	mustExec(`INSERT INTO market_buyers VALUES('cust-b','inst-vn','b-b',?)`, now)
	mustExec(`INSERT INTO seat_subscriptions VALUES('s1','inst-vn','b-a','active',?,0)`, now+86400)
	mustExec(`INSERT INTO seat_subscriptions VALUES('s2','inst-vn','b-b','active',?,0)`, now-10) // ended
	if got := d.SeatDomains("cust-a"); !got["nodevn.example.com"] || len(got) != 1 {
		t.Fatalf("seat holder domains %v", got)
	}
	if got := d.SeatDomains("cust-b"); len(got) != 0 {
		t.Fatalf("ended seat still listed: %v", got)
	}
	if got := d.SeatDomains(""); len(got) != 0 {
		t.Fatalf("anonymous %v", got)
	}
	sum, err := d.HomeSummary()
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(sum)
	if !strings.Contains(string(raw), `"country":"VN"`) || strings.Contains(string(raw), `"mine"`) {
		t.Fatalf("home payload: %s", raw)
	}
}
