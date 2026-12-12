package relay

import (
	"io"
	"sync/atomic"
	"testing"
	"time"
)

// The byte counters move while a session runs, not only when it ends
// (2026-11-28: relay_status showed ~0 bytes for live sessions).
func TestCopyCountedIsLive(t *testing.T) {
	for _, bps := range []int64{0, 1 << 20} {
		pr, pw := io.Pipe()
		var count atomic.Int64
		done := make(chan int64, 1)
		go func() { done <- copyCounted(io.Discard, pr, bps, &count) }()
		if _, err := pw.Write(make([]byte, 1000)); err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(2 * time.Second)
		for count.Load() < 1000 && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}
		if got := count.Load(); got != 1000 {
			t.Fatalf("bps=%d: counted %d while the copy still runs, want 1000", bps, got)
		}
		select {
		case <-done:
			t.Fatalf("bps=%d: copy ended early", bps)
		default:
		}
		if _, err := pw.Write(make([]byte, 24)); err != nil {
			t.Fatal(err)
		}
		pw.Close()
		if n := <-done; n != 1024 || count.Load() != 1024 {
			t.Fatalf("bps=%d: copied %d counted %d, want 1024", bps, n, count.Load())
		}
	}
}
