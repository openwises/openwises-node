package instanceweb

import (
	"testing"
)

func TestSeatCapsBody(t *testing.T) {
	b, err := seatCapsBody("zh")
	if err != nil {
		t.Fatal(err)
	}
	caps := b["capabilities"].([]any)
	byID := map[string]map[string]any{}
	for _, c := range caps {
		m := c.(map[string]any)
		byID[m["id"].(string)] = m
	}
	hi := byID["host.info"]
	if hi == nil || hi["allowed"] != false || hi["grantable"] != false || hi["title"] != "查看主机硬件与负载" {
		t.Fatalf("host.info: %v", hi)
	}
	if e := byID["net.egress"]; e["allowed"] != true || e["grantable"] != true {
		t.Fatalf("net.egress: %v", e)
	}
	if v := byID["net.lan_view"]; v["status"] != "enforced" || v["allowed"] != false { // 1.0.43 seat network namespace
		t.Fatalf("net.lan_view: %v", v)
	}
	if b["role"] != "seat" {
		t.Fatal(b["role"])
	}
}

func TestSeatCapsRoute(t *testing.T) {
	for _, rt := range routes {
		if _, ok := rt.match("/portal/seat-caps"); ok && rt.methods["GET"] {
			return
		}
	}
	t.Fatal("GET /portal/seat-caps not routed")
}
