package directory

import (
	"testing"

	"openwises/platform/internal/licensing"
)

type fakeCountryPort struct{ c string }

func (fakeCountryPort) Authority(string) *licensing.AuthoritySnapshot { return nil }
func (fakeCountryPort) PublicEntry(string) (map[string]any, error)    { return nil, nil }
func (f fakeCountryPort) CountryOf(string) string                     { return f.c }

func TestCountryForPrefersRegistry(t *testing.T) {
	ows := "ows127ff8b939398947ea43459e32ea6690.openwises.com"
	legacy := "nvn127ff8b939398947ea43459e32ea6690.openwises.com"
	d := &InstallerDirectory{}
	if got := d.countryFor("i", ows); got != "ZZ" {
		t.Fatalf("no registry, ows name: %s", got)
	}
	if got := d.countryFor("i", legacy); got != "VN" {
		t.Fatalf("no registry, legacy name: %s", got)
	}
	d.Registry = fakeCountryPort{c: "sg"}
	if got := d.countryFor("i", ows); got != "SG" {
		t.Fatalf("registry country: %s", got)
	}
	d.Registry = fakeCountryPort{c: "xx"}
	if got := d.countryFor("i", legacy); got != "VN" {
		t.Fatalf("unknown registry country falls back to the name: %s", got)
	}
}
