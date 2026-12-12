package codexownership

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"
)

// pilot node 2026-11-14: a seat launcher swapped out of band for another launcher
// we shipped, plus Codex runtime keys ([tui], screen_reader_detection_done)
// added to config.toml, must still verify as our managed state. An unknown
// launcher must not.
func TestServiceMarkerShippedLauncherSwapAndRuntimeKeys(t *testing.T) {
	c, codec := markerFixture(t)
	cfg := "model='synthetic-model'\nmodel_provider='openwises'\n[model_providers.openwises]\nname='OpenWises gateway'\nbase_url='https://gateway.example.com/v1'\nwire_api='responses'\n"
	putMarkerFile(t, c, legacyConfigPath, []byte(cfg))
	putMarkerFile(t, c, legacyProviderPath, []byte(`{"key":"synthetic-not-a-real-key","base_url":"https://gateway.example.com/v1"}`))
	oldL, newL, alien := []byte("# shipped launcher A\n"), []byte("# shipped launcher B\n"), []byte("# someone else\n")
	putMarkerFile(t, c, legacyLauncherPath, oldL)
	sealFixture(t, c, codec)
	sum := func(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
	saved := shippedLauncher
	defer func() { shippedLauncher = saved }()
	shippedLauncher = func(s string) bool { return s == sum(oldL) || s == sum(newL) }
	putMarkerFile(t, c, legacyConfigPath, []byte("screen_reader_detection_done = true\n"+cfg+"[tui]\nnotifications = true\n"))
	putMarkerFile(t, c, legacyLauncherPath, newL)
	if state, e := codec.InspectFiles(c); e != nil || state.ConfigurationOwner != "platform" {
		t.Fatal("shipped launcher swap / runtime keys refused", e)
	}
	putMarkerFile(t, c, legacyLauncherPath, alien)
	if _, e := codec.InspectFiles(c); !errors.Is(e, ErrManagedConfigurationChanged) {
		t.Fatal("unknown launcher accepted", e)
	}
}
