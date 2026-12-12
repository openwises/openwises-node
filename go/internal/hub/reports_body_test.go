package hub

import (
	"encoding/json"
	"testing"
)

// a029 2026-11-22: agents 1.0.13 / 1.0.14 (d63fe138) on a machine without a
// global address post "addresses":null (a nil slice). It is an empty list,
// with the same digest as [], so those nodes get their connector.
func TestReportBodyNullAddressesIsEmptyList(t *testing.T) {
	parse := func(raw string) (string, error) {
		var body map[string]any
		if err := json.Unmarshal([]byte(raw), &body); err != nil {
			t.Fatal(err)
		}
		_, _, canonical, digest, err := parseReportBody(body)
		if err == nil && canonical != "[]" {
			t.Fatalf("canonical %s", canonical)
		}
		return digest, err
	}
	// The exact 1.0.13 payload shape (agent test output).
	dNull, err := parse(`{"addresses":null,"instance_id":"d9d909ea-ed6f-46c2-92f4-49b96492d6f7","schema_version":1,"sequence":1}`)
	if err != nil {
		t.Fatalf("null addresses refused: %v", err)
	}
	dEmpty, err := parse(`{"addresses":[],"instance_id":"d9d909ea-ed6f-46c2-92f4-49b96492d6f7","schema_version":1,"sequence":1}`)
	if err != nil || dEmpty != dNull {
		t.Fatalf("empty list: %v digest %s vs %s", err, dEmpty, dNull)
	}
	for _, bad := range []string{
		`{"addresses":"x","instance_id":"i","schema_version":1,"sequence":1}`,
		`{"addresses":{},"instance_id":"i","schema_version":1,"sequence":1}`,
		`{"addresses":[null],"instance_id":"i","schema_version":1,"sequence":1}`,
		`{"addresses":["10.0.0.1"],"instance_id":"i","schema_version":1,"sequence":1}`,
		`{"instance_id":"i","schema_version":1,"sequence":1}`,
	} {
		if _, err := parse(bad); err == nil {
			t.Fatalf("accepted %s", bad)
		}
	}
}
