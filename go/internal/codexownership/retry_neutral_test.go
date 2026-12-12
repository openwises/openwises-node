//go:build linux

package codexownership

import "testing"

func TestRetryNeutralDropsOnlyOurZeroRetryKeys(t *testing.T) {
	in := map[string]any{"name": "OpenWises gateway", "request_max_retries": int64(0), "stream_max_retries": int64(0)}
	out := retryNeutral(in).(map[string]any)
	if len(out) != 1 || out["name"] != "OpenWises gateway" {
		t.Fatalf("zero retry keys kept: %v", out)
	}
	user := map[string]any{"name": "x", "request_max_retries": int64(4)}
	if got := retryNeutral(user).(map[string]any); got["request_max_retries"] != int64(4) {
		t.Fatalf("a user retry choice was dropped: %v", got)
	}
	if retryNeutral(nil) != nil {
		t.Fatal("absent provider changed")
	}
}
