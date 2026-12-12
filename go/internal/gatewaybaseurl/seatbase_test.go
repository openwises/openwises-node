package gatewaybaseurl

import "testing"

func TestSeatBase(t *testing.T) {
	for _, c := range []struct{ ws, pub, want string }{
		{"http://127.0.0.1:3427", "https://ows0123.node.example", "http://127.0.0.1:3427"},
		{"http://127.0.0.1:3427/v1/", "https://ows0123.node.example", "http://127.0.0.1:3427"},
		{"", "https://gw.node.example/", "https://gw.node.example"},
		{"  ", "http://127.0.0.1:3425", "http://127.0.0.1:3425"},
	} {
		if got, err := SeatBase(c.ws, c.pub); err != nil || got != c.want {
			t.Fatalf("%q %q: %q %v", c.ws, c.pub, got, err)
		}
	}
	// a workspace setting that is not in-machine is an error, never the public URL
	if got, err := SeatBase("https://public.example", "https://gw.node.example"); err == nil || got != "" {
		t.Fatalf("%q %v", got, err)
	}
}
