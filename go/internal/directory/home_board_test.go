package directory

import (
	"encoding/json"
	"strings"
	"testing"
)

// 节点实况 (-15w): continent tabs with every real node and the 即将开放
// places, the most-online default, and the subscribed node's override.
func TestHomeBoardTabs(t *testing.T) {
	d := tabsFixture(t, 0)
	s, err := d.HomeSummary()
	if err != nil {
		t.Fatal(err)
	}
	b := s.Board
	var keys []string
	for _, tab := range b.Tabs {
		keys = append(keys, tab.Key)
	}
	if strings.Join(keys, ",") != "AS,NA,EU" {
		t.Fatalf("tabs = %v, want AS,NA,EU (continent order, only with nodes or places)", keys)
	}
	as, na, eu := b.Tabs[0], b.Tabs[1], b.Tabs[2]
	if len(as.Nodes) != 2 || as.Online != 2 || len(as.Places) != 1 || as.Places[0].NameZh != "东京" || as.Places[0].Code != "P01" {
		t.Errorf("AS tab = %+v", as)
	}
	// Online without a seat inventory: the /network/ chip says 暂无空席.
	for _, n := range as.Nodes {
		if n.Status != CardFull || n.Country != "VN" {
			t.Errorf("AS node = %+v", n)
		}
	}
	if len(na.Nodes) != 1 || na.Nodes[0].Status != CardOffline || na.Online != 0 || len(na.Places) != 0 {
		t.Errorf("NA tab = %+v", na)
	}
	if len(eu.Nodes) != 0 || len(eu.Places) != 6 {
		t.Errorf("EU tab = %+v", eu)
	}
	if b.Default != "AS" || len(b.Own) != 0 {
		t.Errorf("default = %q own = %v, want AS (most online), none", b.Default, b.Own)
	}
	// Signed in: the subscribed node's continent opens first; -15x: own
	// lists node numbers, never hosts.
	nums := map[string]int64{"a.example.com": 1, "b.example.com": 2, "c.example.com": 3}
	for i := range b.Tabs {
		for j := range b.Tabs[i].Nodes {
			b.Tabs[i].Nodes[j].NodeNo = nums[b.Tabs[i].Nodes[j].Domain]
		}
	}
	b.ApplyOwn([]string{"gone.example.com", "C.Example.com", "a.example.com"})
	if b.Default != "NA" || len(b.Own) != 2 || b.Own[0] != 3 || b.Own[1] != 1 {
		t.Errorf("after ApplyOwn default = %q own = %v", b.Default, b.Own)
	}
	raw, _ := json.Marshal(s.Board)
	if !strings.Contains(string(raw), `"continents":[`) || !strings.Contains(string(raw), `"placeholders":[`) {
		t.Errorf("board json = %s", raw)
	}
	if strings.Contains(string(raw), "example.com") || strings.Contains(string(raw), `"domain"`) || !strings.Contains(string(raw), `"probe":`) {
		t.Errorf("-15x: board json names a host or lacks the probe path: %s", raw)
	}
}

// The default is the continent with the most online nodes (ties keep the
// continent order); an unknown own node changes nothing.
func TestHomeBoardDefaultMostOnline(t *testing.T) {
	rows := []SiteRow{{Domain: "vn.x", Country: "VN"}, {Domain: "de.x", Country: "DE"}, {Domain: "fr.x", Country: "FR"}, {Domain: "us.x", Country: "US"}}
	live := map[string]NodeLive{"vn.x": {Online: true}, "de.x": {Online: true}, "fr.x": {Online: true}}
	b := homeBoard(rows, live, map[string]int64{"de.x": 7}, nil, nil, nil)
	if b.Default != "EU" {
		t.Fatalf("default = %q, want EU", b.Default)
	}
	if b.Tabs[2].Nodes[0].NodeNo != 7 {
		t.Errorf("node number = %+v", b.Tabs[2].Nodes[0])
	}
	b.ApplyOwn([]string{"nowhere.x"})
	if b.Default != "EU" || len(b.Own) != 0 {
		t.Errorf("unknown own node changed the board: %q %v", b.Default, b.Own)
	}
	tie := homeBoard(rows[:2], live, nil, nil, nil, nil)
	if tie.Default != "AS" {
		t.Errorf("tie default = %q, want AS (continent order)", tie.Default)
	}
	if empty := homeBoard(nil, nil, nil, nil, nil, nil); empty.Default != "" || len(empty.Tabs) != 0 {
		t.Errorf("empty board = %+v", empty)
	}
}

// -15c1: board rows carry the seat figures and the lowest plan, the plan
// only while the node is online; a node without plans has starting null.
func TestHomeBoardSeatsAndPrice(t *testing.T) {
	rows := []SiteRow{
		{Domain: "vn.x", Country: "VN", SeatsTotal: 4, SeatsUsed: 1},
		{Domain: "jp.x", Country: "JP", SeatsTotal: 2, SeatsUsed: 2},
		{Domain: "th.x", Country: "TH"},
	}
	live := map[string]NodeLive{"vn.x": {Online: true}, "th.x": {Online: true}}
	offers := map[string][]HomeOffer{
		"vn.x": {{Name: "b", PriceCents: 4500, Currency: "USD", Period: "month", Seats: 1}, {Name: "a", PriceCents: 2250, Currency: "USD", Period: "month", Seats: 1}},
		"jp.x": {{Name: "c", PriceCents: 1000, Currency: "USD", Period: "month", Seats: 1}},
	}
	b := homeBoard(rows, live, nil, nil, nil, offers)
	by := map[string]HomeBoardNode{}
	for _, tab := range b.Tabs {
		for _, n := range tab.Nodes {
			by[n.Domain] = n
		}
	}
	vn := by["vn.x"]
	if !vn.SeatsHas || vn.SeatsTotal != 4 || vn.SeatsRemaining != 3 || vn.Starting == nil || vn.Starting.PriceCents != 2250 {
		t.Errorf("vn = %+v starting %+v", vn, vn.Starting)
	}
	if jp := by["jp.x"]; !jp.SeatsHas || jp.SeatsRemaining != 0 || jp.Starting != nil {
		t.Errorf("offline jp = %+v (no plan while offline)", jp)
	}
	if th := by["th.x"]; th.SeatsHas || th.Starting != nil {
		t.Errorf("th = %+v", th)
	}
	raw, _ := json.Marshal(by["th.x"])
	if !strings.Contains(string(raw), `"starting":null`) || !strings.Contains(string(raw), `"seatsHas":false`) {
		t.Errorf("json = %s", raw)
	}
}
