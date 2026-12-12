package paymentprotocol

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestConfigFormattingDoesNotRevealCredentials(t *testing.T) {
	key, secret := "SYNTHETIC_API_VALUE_NOT_REAL", "SYNTHETIC_WEBHOOK_VALUE_NOT_REAL"
	cfg := NewConfig(Object{"api_key": key, "webhook_secret": secret, "test": true, "enabled": false})
	for _, format := range []string{"%v", "%+v", "%#v"} {
		t.Run(format, func(t *testing.T) {
			out := fmt.Sprintf(format, cfg)
			if strings.Contains(out, key) || strings.Contains(out, secret) {
				t.Fatal("standard format exposed a synthetic credential value")
			}
		})
	}
	t.Run("JSON", func(t *testing.T) {
		b, err := json.Marshal(cfg)
		if err != nil {
			t.Fatal("summary could not marshal")
		}
		if strings.Contains(string(b), key) || strings.Contains(string(b), secret) {
			t.Fatal("JSON exposed a synthetic credential value")
		}
		var m map[string]bool
		if json.Unmarshal(b, &m) != nil || !m["api_set"] || !m["webhook_set"] || !m["test"] || m["enabled"] {
			t.Fatal("summary lost explicit presence/boolean state")
		}
	})
	if cfg.get("api_key") != key || cfg.get("webhook_secret") != secret {
		t.Fatal("redaction changed private operational values")
	}
}
