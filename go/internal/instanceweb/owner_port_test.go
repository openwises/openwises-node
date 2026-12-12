package instanceweb

import "testing"

// pilot node 1.0.16 (native): the session URL said 18768, the API listens on 8768.
func TestOwnerPagePort(t *testing.T) {
	for _, c := range []struct {
		listen    string
		container bool
		override  string
		want      string
	}{
		{"127.0.0.1:8768", false, "", "8768"},
		{"0.0.0.0:8768", true, "", "18768"},
		{"127.0.0.1:9000", false, "", "9000"},
		{"127.0.0.1:8768", false, "28768", "28768"},
		{"0.0.0.0:8768", true, "bad", "18768"},
		{"", false, "", "18768"},
	} {
		if got := OwnerPagePort(c.listen, c.container, c.override); got != c.want {
			t.Errorf("OwnerPagePort(%q, %v, %q) = %q, want %q", c.listen, c.container, c.override, got, c.want)
		}
	}
}
