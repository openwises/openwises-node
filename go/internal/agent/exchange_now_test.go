package agent

import (
	"os"
	"path/filepath"
	"testing"
)

// 1.0.18: the web's exchange-now marker triggers one early exchange, then
// waits at least exchangeNowMinGap before the next.
func TestTakeExchangeNow(t *testing.T) {
	dir := t.TempDir()
	clock := 1000.0
	s := &OrdersSync{Dir: dir, Clock: func() float64 { return clock }}
	if s.TakeExchangeNow() {
		t.Fatal("no marker: no early exchange")
	}
	mark := func() {
		if err := os.WriteFile(filepath.Join(dir, ExchangeNowName), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	mark()
	if !s.TakeExchangeNow() {
		t.Fatal("marker: early exchange due")
	}
	if _, err := os.Stat(filepath.Join(dir, ExchangeNowName)); !os.IsNotExist(err) {
		t.Fatal("marker not removed")
	}
	mark()
	clock += 3
	if s.TakeExchangeNow() {
		t.Fatal("within the minimum gap")
	}
	clock += exchangeNowMinGap
	if !s.TakeExchangeNow() {
		t.Fatal("after the gap the kept marker counts")
	}
}
