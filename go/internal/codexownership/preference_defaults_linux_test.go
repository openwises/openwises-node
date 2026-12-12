//go:build linux

package codexownership

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestPreferenceDefaultsPreserveTheExistingServiceSeal(t *testing.T) {
	c, codec := markerFixture(t)
	provider := "[model_providers.openwises]\nname='OpenWises gateway'\nbase_url='https://gateway.example.com/v1'\nwire_api='responses'\n"
	putMarkerFile(t, c, legacyConfigPath, []byte("model='synthetic-model'\nmodel_provider='openwises'\n"+provider))
	putMarkerFile(t, c, legacyProviderPath, []byte(`{"key":"synthetic-only","base_url":"https://gateway.example.com/v1"}`))
	putMarkerFile(t, c, legacyLauncherPath, []byte("# inert test launcher; not executed\n"))
	sealFixture(t, c, codec)
	before, err := os.ReadFile(filepath.Join(c.Home, legacyMarkerPath))
	if err != nil {
		t.Fatal(err)
	}
	putMarkerFile(t, c, legacyConfigPath, []byte("model='synthetic-model'\nmodel_provider='openwises'\nweb_search='live'\napproval_policy='on-request'\nsandbox_mode='workspace-write'\n[sandbox_workspace_write]\nnetwork_access=true\n"+provider))
	state, err := codec.InspectFiles(c)
	if err != nil || state.ConfigurationOwner != "platform" {
		t.Fatal("preference-only defaults invalidated the existing seal", err)
	}
	after, err := os.ReadFile(filepath.Join(c.Home, legacyMarkerPath))
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("preference update minted or changed a marker", err)
	}
}
