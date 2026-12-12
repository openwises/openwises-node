package gatewaybaseurl

import "testing"

func TestNormalizeWorkspace(t *testing.T) {
	for in, want := range map[string]string{
		"http://127.0.0.1:3427":       "http://127.0.0.1:3427/v1",
		"http://127.0.0.1:3427/":      "http://127.0.0.1:3427/v1",
		"http://172.17.0.1:3426/v1":   "http://172.17.0.1:3426/v1",
		"http://10.0.0.5:8080/v1/":    "http://10.0.0.5:8080/v1",
		"http://[::1]:3427":           "http://[::1]:3427/v1",
		" http://192.168.1.2:1 ":      "http://192.168.1.2:1/v1",
		"http://[::ffff:127.0.0.1]:9": "http://127.0.0.1:9/v1",
	} {
		if got, err := NormalizeWorkspace(in); err != nil || got != want {
			t.Errorf("%q: %q %v", in, got, err)
		}
	}
	for _, in := range []string{"", "https://127.0.0.1:3427", "http://127.0.0.1", "http://127.0.0.1:0",
		"http://127.0.0.1:65536", "http://localhost:3427", "http://8.8.8.8:80", "http://gw.example.com:80",
		"http://u@127.0.0.1:1", "http://127.0.0.1:1/x", "http://127.0.0.1:1/?a", "http://127.0.0.1:1#f",
		"http://[fe80::1%25eth0]:1", "http://127.0.0.1:01", "http://127.0.0.1:+1"} {
		if got, err := NormalizeWorkspace(in); err == nil {
			t.Errorf("%q accepted: %q", in, got)
		}
	}
	if r, err := WorkspaceRoot("http://127.0.0.1:3427/v1"); err != nil || r != "http://127.0.0.1:3427" {
		t.Fatal(r, err)
	}
}
