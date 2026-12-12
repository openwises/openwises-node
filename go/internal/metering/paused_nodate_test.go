package metering

import (
	"strings"
	"testing"
	"time"
)

// (c) 1.0.27: never a resume time in the past.
func TestPausedMessageNeverPast(t *testing.T) {
	past := time.Now().Add(-24 * time.Hour)
	if got := PausedMessage(past); got != PausedNoDateMessage {
		t.Fatalf("past paused: %q", got)
	}
	if got := ExhaustedMessage(past); got != ExhaustedNoDateMessage {
		t.Fatalf("past exhausted: %q", got)
	}
	if got := PausedMessage(time.Now().Add(2 * time.Hour)); !strings.Contains(got, "paused until ") {
		t.Fatalf("future paused: %q", got)
	}
	for _, m := range []string{PausedNoDateMessage, ExhaustedNoDateMessage} {
		if strings.Contains(m, "until") || strings.Contains(m, "UTC") {
			t.Fatalf("no-date message has a date: %q", m)
		}
	}
}
