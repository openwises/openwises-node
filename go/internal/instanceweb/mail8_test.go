package instanceweb

import (
	"context"
	"testing"
)

// 1.0.17: mails follow the account's site language; en/zh text unchanged.
func TestMailEightLanguages(t *testing.T) {
	if got := mailf("en", "{user}, hello:\n\nYour account has been restored; your original key works again.\n\n", "user", "bob"); got != "bob, hello:\n\nYour account has been restored; your original key works again.\n\n" {
		t.Fatalf("en %q", got)
	}
	if got := mailf("fr", "Your AI API account is ready"); got != "Votre compte AI API est prêt" {
		t.Fatalf("fr %q", got)
	}
	if got := mailf("de", "{user}, your {product} account is ready.", "user", "bob", "product", "OpenWises"); got != "bob, Ihr OpenWises-Konto ist bereit." {
		t.Fatalf("de %q", got)
	}
	a := publicOffersApp(t)
	ctx := context.Background()
	u := map[string]any{"id": int64(77), "lang": "en"}
	if l := a.mailLang(ctx, u); l != "en" {
		t.Fatalf("default %q", l)
	}
	if err := a.Store.KVSet(ctx, kvUILang(77), "th", 1); err != nil {
		t.Fatal(err)
	}
	if l := a.mailLang(ctx, u); l != "th" {
		t.Fatalf("ui_lang %q", l)
	}
	if siteLangPage("vi") != "en" || siteLangPage("zh") != "zh" {
		t.Fatal("page language")
	}
}
