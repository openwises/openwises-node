package agent

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"openwises/platform/internal/nodeconnectivity"
)

func TestReadNodeRelease(t *testing.T) {
	dir := t.TempDir()
	v := filepath.Join(dir, "VERSION")
	st := filepath.Join(dir, "status.json")
	if readNodeRelease(v, st) != nil {
		t.Fatal("no VERSION: want nothing")
	}
	os.WriteFile(v, []byte("1.0.5\n"), 0o600)
	r := readNodeRelease(v, st)
	if r == nil || r.Version != "1.0.5" || !r.AutoUpdate || r.Last != nil {
		t.Fatalf("version only: %+v", r)
	}
	os.WriteFile(st, []byte(`{"schema_version":1,"auto_update":false,"current":"1.0.5","last":{"result":"rolled_back","from":"1.0.5","to":"1.0.6","at":1763100000,"reason":"healthz"}}`), 0o600)
	r = readNodeRelease(v, st)
	if r == nil || r.AutoUpdate || r.Last == nil || r.Last.Result != "rolled_back" || r.Last.Reason != "healthz" || r.Last.To != "1.0.6" {
		t.Fatalf("status: %+v", r)
	}
	os.WriteFile(st, []byte(`{"schema_version":1,"last":{"result":"weird","from":"1.0.5","to":"1.0.6","at":1,"reason":"x"}}`), 0o600)
	if r = readNodeRelease(v, st); r == nil || r.Last != nil {
		t.Fatalf("invalid last must be dropped: %+v", r)
	}
	os.WriteFile(v, []byte("dev"), 0o600)
	if readNodeRelease(v, st) != nil {
		t.Fatal("bad version: want nothing")
	}
}

type fakeReleaseSender struct {
	fakeNodeConfigSender
	releases []*connectivity.NodeRelease
	refuse   int
}

func (f *fakeReleaseSender) ExchangeNodeConfigFull(ctx context.Context, applied int64, usage []connectivity.SeatUsage, ws *connectivity.SeatWorkspaces, ide []string, rel *connectivity.NodeRelease) (*connectivity.NodeConfigReply, error) {
	f.releases = append(f.releases, rel)
	if rel != nil && f.refuse != 0 {
		return nil, &connectivity.StatusError{Status: f.refuse}
	}
	return f.ExchangeNodeConfig(ctx, applied, usage, ws)
}

func TestOrdersSyncSendsNodeRelease(t *testing.T) {
	now := float64(time.Now().Unix())
	mk := func(refuse int) (*fakeReleaseSender, *OrdersSync) {
		f := &fakeReleaseSender{refuse: refuse}
		f.fakeOrdersSender = fakeOrdersSender{reply: func([]connectivity.OrderAck) *connectivity.OrdersReply {
			return &connectivity.OrdersReply{InstanceID: "inst-1"}
		}}
		f.cfg = func(int64) (*connectivity.NodeConfigReply, error) { return &connectivity.NodeConfigReply{Rev: 1}, nil }
		s := &OrdersSync{Dir: t.TempDir(), Sender: f, Clock: func() float64 { return now },
			Release: func() *connectivity.NodeRelease { return &connectivity.NodeRelease{Version: "1.0.5", AutoUpdate: true} }}
		return f, s
	}
	f, s := mk(0)
	if err := s.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(f.releases) != 1 || f.releases[0] == nil || f.releases[0].Version != "1.0.5" {
		t.Fatalf("release not sent: %+v", f.releases)
	}
	// An older centre refuses the key: the exchange goes again without it
	// (the plain exchange, f.applied) and none is sent for 30 minutes.
	f, s = mk(400)
	if err := s.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(f.releases) != 1 || f.releases[0] == nil || len(f.applied) != 1 || s.relHoldUntil <= now {
		t.Fatalf("refusal fallback: %+v hold %v", f.releases, s.relHoldUntil)
	}
}
