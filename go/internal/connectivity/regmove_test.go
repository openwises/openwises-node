package connectivity

import (
	"strings"
	"testing"
)

func TestRegistryHostnameMove(t *testing.T) {
	rt := newRegistryTest(t, "direct")
	row, err := rt.reg.Enroll("instance-A", testOwnerID, []string{"8.8.8.8"}, nil, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	old := row["hostname"].(string)
	if !strings.HasPrefix(old, "nvn") {
		t.Fatalf("allocated %s", old)
	}
	if c, err := rt.reg.Country("instance-A"); err != nil || c != "vn" {
		t.Fatalf("stored country %q %v", c, err)
	}
	if _, has := row["previous_hostname"]; has {
		t.Fatal("previous_hostname on a fresh row")
	}
	moved := MovedHostname(old, "example.invalid")
	if err := rt.reg.MoveHostname("instance-A", old, "ows"+strings.Repeat("0", 32)+".example.invalid"); err == nil {
		t.Fatal("foreign ows name accepted")
	}
	if err := rt.reg.MoveHostname("instance-A", old, moved); err != nil {
		t.Fatal(err)
	}
	if err := rt.reg.MoveHostname("instance-A", old, moved); err != nil { // idempotent
		t.Fatal(err)
	}
	row, _ = rt.reg.Row("instance-A")
	if row["hostname"] != moved || row["previous_hostname"] != old {
		t.Fatalf("row after move: %v / %v", row["hostname"], row["previous_hostname"])
	}
	if c, _ := rt.reg.Country("instance-A"); c != "vn" {
		t.Fatalf("country after move %q", c)
	}
	if err := rt.reg.ClearPreviousHostname("instance-A"); err != nil {
		t.Fatal(err)
	}
	if row, _ = rt.reg.Row("instance-A"); row["previous_hostname"] != nil {
		t.Fatal("previous_hostname kept")
	}
}
