package modproxy

import (
	"net/http/httptest"
	"testing"
)

// Node 1.0.27 (KVM e2e finding): a real node runs without MODPROXY_MAIN_HOST,
// so retired cloud IDE hosts fell through to the instance web (200). They
// must answer 404 on their own; other hosts are unchanged.
func TestRetiredIDEHostsAre404WithoutMainHost(t *testing.T) {
	r := newRig(t, func(c *Config) { c.MainHost = "" })
	for _, h := range []string{"ide-0123456789abcdef01234567.node.example", "ide-7.node.example", "IDE-7.node.example:443"} {
		q := httptest.NewRequest("GET", "/", nil)
		q.Host = h
		w := httptest.NewRecorder()
		r.p.ServeHTTP(w, q)
		if w.Code != 404 {
			t.Fatalf("%s: %d, want 404", h, w.Code)
		}
	}
	// a name that only looks similar is not a retired IDE host
	if isRetiredIDEHost("ide-node.example") || isRetiredIDEHost("myide-7.example") || isRetiredIDEHost("node.example") {
		t.Fatal("non-IDE host treated as retired IDE host")
	}
}
