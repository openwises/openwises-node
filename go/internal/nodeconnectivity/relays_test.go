package connectivity

import "testing"

func TestTakeRelays(t *testing.T) {
	parse := func(s string) *Record {
		v, err := ParseOrderedJSON([]byte(s))
		if err != nil {
			t.Fatal(err)
		}
		return v.(*Record)
	}
	list, present, ok := takeRelays(parse(`{"relays":[{"id":"de1","url":"wss://de1.example/leg","ticket":"a.b"}]}`), true)
	if !ok || !present || len(list) != 1 || list[0].ID != "de1" {
		t.Fatalf("valid: %v %v %v", list, present, ok)
	}
	for _, bad := range []string{`{"relays":[{"id":"x","url":"https://x/leg","ticket":"a"}]}`, `{"relays":[{"id":"x","url":"wss://x/leg"}]}`, `{"relays":{}}`} {
		if _, _, ok := takeRelays(parse(bad), true); ok {
			t.Errorf("%s accepted", bad)
		}
	}
	doc := parse(`{"relays":[{"id":"de1","url":"wss://de1.example/leg","ticket":"a.b"}]}`)
	if _, present, ok := takeRelays(doc, false); !ok || present || doc.Has("relays") {
		t.Fatal("not sent for: kept")
	}
}
