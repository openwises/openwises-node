package seatcheckout

import "testing"

func TestMatchManualNodes(t *testing.T) {
	nodes := []ManualNode{
		{InstanceID: "b11d4ebe-ef24-48e0-8c3b-bff7a53ee174", Hostname: "ows127ff8b939398947ea43459e32ea6690.openwises.com", City: "河内", Country: "VN", OwnerEmail: "owner@example.com"},
		{InstanceID: "2c9d0a81-128b-4008-9d51-01000f46ae9a", Hostname: "ows04174881186178c608578f7222feaf33.openwises.com", City: "嘉林", Country: "VN", OwnerEmail: "owner@example.com"},
		{InstanceID: "x-1", Hostname: "ows99.openwises.com", City: "Tokyo", Country: "JP", OwnerEmail: "other@example.com"},
	}
	one := map[string]string{
		"河内":                                  "b11d4ebe-ef24-48e0-8c3b-bff7a53ee174",
		"ows127ff8b939398947ea43459e32ea6690": "b11d4ebe-ef24-48e0-8c3b-bff7a53ee174",
		"https://OWS127FF8B939398947EA43459E32EA6690.openwises.com/": "b11d4ebe-ef24-48e0-8c3b-bff7a53ee174",
		"b11d4ebe-ef24-48e0-8c3b-bff7a53ee174":                       "b11d4ebe-ef24-48e0-8c3b-bff7a53ee174",
		"tokyo":                                                      "x-1",
		"日本":                                                         "x-1",
		"Japan":                                                      "x-1",
		"other@example.com":                                          "x-1",
	}
	for q, want := range one {
		if m := MatchManualNodes(nodes, q); len(m) != 1 || m[0].InstanceID != want {
			t.Fatalf("%q: %+v", q, m)
		}
	}
	for q, n := range map[string]int{"越南": 2, "VN": 2, "Vietnam": 2, "": 3, "nowhere": 0, "owner@example.com": 2} {
		if m := MatchManualNodes(nodes, q); len(m) != n {
			t.Fatalf("%q: %d matches, want %d", q, len(m), n)
		}
	}
}
