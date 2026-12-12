package connectivity

import (
	"regexp"
	"testing"
)

func TestOwsHostnames(t *testing.T) {
	z := "openwises.com"
	for h, want := range map[string]bool{
		"nxx127ff8b939398947ea43459e32ea6690.openwises.com": true,
		"nus127ff8b939398947ea43459e32ea6690.openwises.com": true,
		"ows127ff8b939398947ea43459e32ea6690.openwises.com": true,
		"ows127ff8b939398947ea43459e32ea669.openwises.com":  false,
		"owx127ff8b939398947ea43459e32ea6690.openwises.com": false,
		"ows127ff8b939398947ea43459e32ea6690.example.com":   false,
	} {
		if ValidHostname(h, z) != want {
			t.Fatalf("%s: want %v", h, want)
		}
	}
	if !IsLegacyHostname("nxx127ff8b939398947ea43459e32ea6690.openwises.com", z) ||
		IsLegacyHostname("ows127ff8b939398947ea43459e32ea6690.openwises.com", z) {
		t.Fatal("IsLegacyHostname")
	}
	if h := NewHostname("", "xx", z); !regexp.MustCompile(`^nxx[0-9a-f]{32}\.openwises\.com$`).MatchString(h) {
		t.Fatalf("default style %s", h)
	}
	if h := NewHostname("ows", "us", z); !regexp.MustCompile(`^ows[0-9a-f]{32}\.openwises\.com$`).MatchString(h) || !ValidHostname(h, z) {
		t.Fatalf("ows style %s", h)
	}
}
