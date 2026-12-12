package instanceweb

import (
	"encoding/json"
	"testing"

	"openwises/platform/internal/legacybrand"
)

func TestAdmParseAddrVectors(t *testing.T) {
	data, err := legacybrand.ReadFixture("testdata/adm_parseaddr_vectors.json")
	if err != nil {
		t.Fatalf("read vectors: %v", err)
	}
	var vectors []struct {
		In   string `json:"in"`
		Name string `json:"name"`
		Addr string `json:"addr"`
	}
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatalf("decode vectors: %v", err)
	}
	if len(vectors) < 400 {
		t.Fatalf("only %d vectors", len(vectors))
	}
	fails := 0
	for _, v := range vectors {
		name, addr := admParseAddr(v.In)
		if name != v.Name || addr != v.Addr {
			fails++
			t.Errorf("admParseAddr(%q) = (%q, %q), want (%q, %q)", v.In, name, addr, v.Name, v.Addr)
		}
	}
	t.Logf("%d vectors, %d mismatches", len(vectors), fails)
}
