package paymentconfig

import (
	"encoding/json"
	"fmt"
	"openwises/platform/internal/paymentprotocol"
	"strings"
	"testing"
)

func TestReceiptContextPrivateBinding(t *testing.T) {
	cfg := synthetic()
	cfg["enabled"] = false
	cfg["operator_collection_enabled"] = false
	s, e := NormalizeProvider(cfg, true)
	if e != nil {
		t.Fatal(e)
	}
	rawHash := strings.Repeat("a", 64)
	ctx, e := paymentprotocol.OrderContextHash("stripe", "mp_SYNTHETIC_PRIVATE", "test", rawHash)
	if e != nil {
		t.Fatal(e)
	}
	if e = s.RequireReceiptContext("mp_SYNTHETIC_PRIVATE", "test", rawHash, ctx); e != nil {
		t.Fatal("disabled new collection lost old receipt context")
	}
	for _, args := range [][4]string{{"mp_OTHER", "test", rawHash, ctx}, {"mp_SYNTHETIC_PRIVATE", "live", rawHash, ctx}, {"mp_SYNTHETIC_PRIVATE", "test", strings.Repeat("b", 64), ctx}, {"mp_SYNTHETIC_PRIVATE", "test", rawHash, "changed"}} {
		if e = s.RequireReceiptContext(args[0], args[1], args[2], args[3]); e == nil || strings.Contains(e.Error(), "SYNTHETIC") {
			t.Fatal("mismatched frozen context accepted or exposed")
		}
	}
	opaque, e := s.ReceiptConfig()
	if e != nil {
		t.Fatal(e)
	}
	b, _ := json.Marshal(opaque)
	if strings.Contains(string(b), "SYNTHETIC") || strings.Contains(fmt.Sprintf("%#v", opaque), "SYNTHETIC") {
		t.Fatal("opaque receipt config exposed values")
	}
	if _, e = (Snapshot{}).ReceiptConfig(); e == nil {
		t.Fatal("zero snapshot created receipt capability")
	}
}
func TestReceiptConcreteOwner(t *testing.T) {
	a := owner(t)
	b := owner(t)
	r := New(a, nil)
	if r.RequireOwner(a) != nil || r.RequireOwner(b) == nil {
		t.Fatal("concrete store ownership mismatch")
	}
}
