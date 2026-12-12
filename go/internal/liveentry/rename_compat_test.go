package liveentry

import (
	"net/http"
	"testing"
)

// The proxy header is read under its new name and, for one release, its
// legacy name; a client-injected second header that disagrees with the
// proxy-set one voids both.
func TestRenameClientIPHeader(t *testing.T) {
	for _, c := range []struct{ cur, legacy, want string }{
		{"", "", ""},
		{"203.0.113.7", "", "203.0.113.7"},
		{"", "203.0.113.7", "203.0.113.7"},
		{"203.0.113.7", "203.0.113.7", "203.0.113.7"},
		{"198.51.100.1", "203.0.113.7", ""},
	} {
		h := http.Header{}
		if c.cur != "" {
			h.Set("X-OpenWises-Client-IP", c.cur)
		}
		if c.legacy != "" {
			h.Set("X-WisesPi-Client-IP", c.legacy)
		}
		if got := clientIPHeader(h); got != c.want {
			t.Fatalf("%+v: got %q", c, got)
		}
	}
}
