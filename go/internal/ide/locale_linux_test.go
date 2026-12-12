//go:build linux

package ide

import (
	"os"
	"path/filepath"
	"testing"
)

func TestApplyCodeServerLocale(t *testing.T) {
	home, settings := settingsHome(t, "{}")
	argv := filepath.Join(filepath.Dir(settings), "argv.json") // <user-data-dir>/User/argv.json
	if ch, err := ApplyCodeServerLocale(home, "en"); err != nil || !ch {
		t.Fatal(ch, err)
	}
	if b, _ := os.ReadFile(argv); string(b) != "{\n  \"locale\": \"en\"\n}\n" {
		t.Fatalf("%q", b)
	}
	if err := os.WriteFile(argv, []byte(`{"locale":"en","enable-crash-reporter":false}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if ch, err := ApplyCodeServerLocale(home, "zh-cn"); err != nil || !ch {
		t.Fatal(ch, err)
	}
	b, _ := os.ReadFile(argv)
	if !contains(string(b), `"locale": "zh-cn"`) || !contains(string(b), `"enable-crash-reporter": false`) {
		t.Fatalf("%s", b)
	}
	if ch, _ := ApplyCodeServerLocale(home, "zh-cn"); ch {
		t.Fatal("unchanged locale rewritten")
	}
	if err := os.WriteFile(argv, []byte("// comment\n{\"locale\":\"en\"}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if ch, err := ApplyCodeServerLocale(home, "zh-cn"); err != nil || ch {
		t.Fatal("file with comments rewritten", ch, err)
	}
	if _, err := ApplyCodeServerLocale(home, "fr"); err == nil {
		t.Fatal("unsupported locale accepted")
	}
}

func contains(s, sub string) bool {
	return len(s) >= len(sub) && (s == sub || len(sub) == 0 || indexOf(s, sub) >= 0)
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
