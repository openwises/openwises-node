package instanceweb

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestRelaysFile(t *testing.T) {
	d := t.TempDir()
	p := filepath.Join(d, "relays.json")
	if _, ok := readRelays(p); ok {
		t.Fatal("missing file read as relays")
	}
	_ = os.WriteFile(p, []byte(`{"node":"inst-1","relays":[{"id":"r1","url":"wss://r1.example/leg","ticket":"t"},{"id":"r2","url":"http://plain.example/leg","ticket":"t"},{"id":"","url":"wss://x/leg","ticket":"t"}]}`), 0o600)
	doc, ok := readRelays(p)
	if !ok || len(doc.Relays) != 1 || doc.Relays[0].ID != "r1" {
		t.Fatalf("filter: %+v %v", doc, ok)
	}
	_ = os.WriteFile(p, []byte(`{"node":"../bad","relays":[]}`), 0o600)
	if _, ok := readRelays(p); ok {
		t.Fatal("bad node id accepted")
	}
}

func TestNoRelaysFileIsANoOp(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	done := make(chan struct{})
	go func() { RunRelayLegs(ctx, nil, ""); close(done) }()
	select {
	case <-done:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("RunRelayLegs without a file did not return at once")
	}
}
