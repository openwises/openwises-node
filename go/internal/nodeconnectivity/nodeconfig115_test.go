package connectivity

import "testing"

func TestTakeSeatPolicy(t *testing.T) {
	parse := func(s string) *Record {
		v, err := ParseOrderedJSON([]byte(s))
		if err != nil {
			t.Fatal(err)
		}
		return v.(*Record)
	}
	for body, want := range map[string]bool{
		`{"seat_policy":{"upstream_week_stop_pct":95,"no_h5_limit":true}}`: true,
		`{"seat_policy":{}}`: true,
		`{}`:                 true,
		`{"seat_policy":{"upstream_week_stop_pct":20}}`: false,
		`{"seat_policy":{"no_h5_limit":"yes"}}`:         false,
		`{"seat_policy":{"other":1}}`:                   false,
		`{"seat_policy":[]}`:                            false,
	} {
		if got := takeSeatPolicy(parse(body), true); got != want {
			t.Errorf("%s: %v want %v", body, got, want)
		}
	}
	doc := parse(`{"seat_policy":{"upstream_week_stop_pct":95}}`)
	if !takeSeatPolicy(doc, false) || doc.Has("seat_policy") {
		t.Fatal("not sent for: key kept")
	}
}

func TestValidUpstream(t *testing.T) {
	p := int64(40)
	ok := UpstreamRow{Ref: "0123456789ab", Family: "claude", Tier: "ultra", Status: "ok", H5Used: &p}
	if !ValidUpstream([]UpstreamRow{ok}) {
		t.Fatal("valid row refused")
	}
	bad := []UpstreamRow{{Ref: "x", Family: "claude", Status: "ok"}, {Ref: "0123456789ab", Family: "gemini", Status: "ok"},
		{Ref: "0123456789ab", Family: "claude", Status: "weird"}, {Ref: "0123456789ab", Family: "claude", Tier: "max_20x", Status: "ok"}}
	for _, r := range bad {
		if ValidUpstream([]UpstreamRow{r}) {
			t.Errorf("invalid row sent: %+v", r)
		}
	}
	if ValidUpstream([]UpstreamRow{ok, ok}) {
		t.Error("duplicate ref sent")
	}
}
