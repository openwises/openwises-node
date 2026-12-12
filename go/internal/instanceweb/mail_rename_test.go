package instanceweb

import (
	"context"
	"testing"

	"openwises/platform/internal/legacybrand"
)

// Mail settings rename (2026-11-13): stored pre-rename values move once,
// and the legacy kv keys / env names are still read as a fallback.
func TestMailNamesMigrateAndFallback(t *testing.T) {
	a := portalUsersApp(t)
	ctx := context.Background()
	env := map[string]string{"PLATFORM_" + legacybrand.Upper + "_MAIL_FROM": "env@example.invalid"}
	a.Settings.Env = func(k string) string { return env[k] }
	for k, v := range map[string]string{"mail_provider": legacybrand.Word + "-mail", legacybrand.Word + "_mail_url": "https://m.example.invalid/send", legacybrand.Word + "_mail_api_key": "k1"} {
		if err := a.Store.KVSet(ctx, k, v, 1); err != nil {
			t.Fatal(err)
		}
	}
	// fallback before the migration
	if got := a.admMailProvider(ctx); got != "openwises-mail" {
		t.Fatalf("provider %q", got)
	}
	cfg := a.admMailAPIConfig(ctx, "openwises-mail")
	if cfg["url"] != "https://m.example.invalid/send" || cfg["key"] != "k1" || cfg["from"] != "env@example.invalid" {
		t.Fatalf("fallback cfg %v", cfg)
	}
	if err := a.MigrateMailNames(ctx); err != nil {
		t.Fatal(err)
	}
	if err := a.MigrateMailNames(ctx); err != nil { // idempotent
		t.Fatal(err)
	}
	for k, want := range map[string]string{"mail_provider": "openwises-mail", "openwises_mail_url": "https://m.example.invalid/send", "openwises_mail_api_key": "k1"} {
		if v, ok, _ := a.Store.KVGet(ctx, k); !ok || v != want {
			t.Fatalf("%s = %q %v", k, v, ok)
		}
	}
	for _, k := range []string{legacybrand.Word + "_mail_url", legacybrand.Word + "_mail_api_key"} {
		if _, ok, _ := a.Store.KVGet(ctx, k); ok {
			t.Fatalf("%s still stored", k)
		}
	}
}
