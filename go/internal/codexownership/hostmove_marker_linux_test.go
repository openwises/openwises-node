package codexownership

import (
	"errors"
	"strings"
	"testing"
)

// A marker sealed before the node's hostname move (n<cc><hex> -> ows<hex>)
// still verifies on the new origin; any other origin change does not.
func TestServiceMarkerAfterHostnameMove(t *testing.T) {
	c, codec := markerFixture(t)
	hex := strings.Repeat("a", 32)
	c.PortalOrigin = "https://nxx" + hex + ".openwises.com"
	putMarkerFile(t, c, legacyConfigPath, []byte("model='synthetic-model'\nmodel_provider='openwises'\n[model_providers.openwises]\nname='OpenWises 网关'\nbase_url='https://gateway.example.com/v1'\nwire_api='responses'\n"))
	putMarkerFile(t, c, legacyProviderPath, []byte(`{"key":"synthetic-not-a-real-key","base_url":"https://gateway.example.com/v1"}`))
	putMarkerFile(t, c, legacyLauncherPath, []byte("# inert synthetic launcher; never executed\n"))
	sealFixture(t, c, codec)
	moved := c
	moved.PortalOrigin = "https://ows" + hex + ".openwises.com"
	if state, e := codec.InspectFiles(moved); e != nil || state.ConfigurationOwner != "platform" {
		t.Fatal("moved origin rejected", e)
	}
	for _, o := range []string{"https://ows" + strings.Repeat("b", 32) + ".openwises.com", "https://other.example.com"} {
		other := c
		other.PortalOrigin = o
		if _, e := codec.InspectFiles(other); !errors.Is(e, ErrManagedConfigurationChanged) {
			t.Fatal("other origin accepted", o, e)
		}
	}
}
