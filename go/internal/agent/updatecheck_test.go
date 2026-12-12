package agent

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"openwises/platform/internal/nodeconnectivity"
	"openwises/platform/internal/nodelicensing"
)

type fakeCapsSender struct {
	fakeNodeConfigSender
	caps     [][]string
	refuse   bool // an older centre: 400 for a request with caps
	updateAt int64
}

func (f *fakeCapsSender) ExchangeNodeConfigCaps(ctx context.Context, applied int64, usage []connectivity.SeatUsage, ws *connectivity.SeatWorkspaces,
	ide []string, rel *connectivity.NodeRelease, caps []string) (*connectivity.NodeConfigReply, error) {
	f.caps = append(f.caps, caps)
	if f.refuse {
		return nil, &connectivity.StatusError{Status: 400, Code: "invalid_request"}
	}
	r, err := f.ExchangeNodeConfig(ctx, applied, usage, ws)
	if r != nil {
		r.UpdateCheckAt = f.updateAt
	}
	return r, err
}

func capsSetup(t *testing.T, installed bool) (*OrdersSync, *fakeCapsSender, string, *float64) {
	t.Helper()
	data := t.TempDir()
	orders := filepath.Join(data, "platform-orders")
	upd := filepath.Join(data, "node-update")
	for _, d := range []string{orders, upd} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	st := `{"schema_version":1,"installed":false,"mode":"container"}`
	if installed {
		st = `{"schema_version":1,"installed":true,"current":"1.0.14","running":false}`
	}
	if err := os.WriteFile(filepath.Join(upd, "status.json"), []byte(st), 0o600); err != nil {
		t.Fatal(err)
	}
	doc := nodeDocRecord(t)
	f := &fakeCapsSender{}
	f.fakeOrdersSender = fakeOrdersSender{reply: func([]connectivity.OrderAck) *connectivity.OrdersReply {
		return &connectivity.OrdersReply{InstanceID: "inst-1"}
	}}
	f.cfg = func(int64) (*connectivity.NodeConfigReply, error) {
		return &connectivity.NodeConfigReply{Rev: 7, Config: doc}, nil
	}
	now := float64(time.Now().Unix())
	s := &OrdersSync{Dir: orders, Sender: f, Clock: func() float64 { return now }, UpdateDir: upd}
	return s, f, upd, &now
}

// The cap goes out only with a root updater; a centre request is turned
// into check-now once per at.
func TestUpdateCheckCapAndCheckNow(t *testing.T) {
	s, f, upd, _ := capsSetup(t, true)
	f.updateAt = 1790000000
	if err := s.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(f.caps) != 1 || strings.Join(f.caps[0], ",") != "update_check" {
		t.Fatalf("caps %v", f.caps)
	}
	if _, err := os.Stat(filepath.Join(upd, "check-now")); err != nil {
		t.Fatal("check-now not left")
	}
	if st, _ := os.Stat(filepath.Join(upd, "check-now")); st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", st.Mode())
	}
	if s.lastUpdateCheck() != 1790000000 {
		t.Fatalf("at not recorded: %d", s.lastUpdateCheck())
	}
	// The updater took the file; the same at again leaves nothing.
	_ = os.Remove(filepath.Join(upd, "check-now"))
	_ = s.Sync(context.Background())
	if _, err := os.Stat(filepath.Join(upd, "check-now")); err == nil {
		t.Fatal("same at handled twice")
	}
	// A newer request does.
	f.updateAt = 1790000600
	_ = s.Sync(context.Background())
	if _, err := os.Stat(filepath.Join(upd, "check-now")); err != nil {
		t.Fatal("newer at not handled")
	}
	// The key never reaches the web's hand-off.
	raw, _ := os.ReadFile(filepath.Join(s.Dir, nodeConfigName))
	if strings.Contains(string(raw), "update_check") {
		t.Fatalf("hand-off carries update_check: %s", raw)
	}
}

// No root updater (container under Docker Desktop): no cap, and an
// update_check the centre should not have sent is ignored.
func TestUpdateCheckNoUpdaterNoCap(t *testing.T) {
	s, f, upd, _ := capsSetup(t, false)
	f.updateAt = 1790000000
	if err := s.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(f.caps) != 0 || len(f.applied) != 1 {
		t.Fatalf("caps %v applied %v", f.caps, f.applied)
	}
	if _, err := os.Stat(filepath.Join(upd, "check-now")); err == nil {
		t.Fatal("check-now without the cap")
	}
}

// A centre before its caps release refuses the key: the exchange is sent
// again without it and the caps wait 30 minutes.
func TestUpdateCheckOlderCentreFallsBack(t *testing.T) {
	s, f, upd, now := capsSetup(t, true)
	f.refuse = true
	f.updateAt = 1790000000
	if err := s.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(f.caps) != 1 || len(f.applied) != 1 {
		t.Fatalf("caps %v applied %v", f.caps, f.applied)
	}
	if _, err := os.Stat(filepath.Join(s.Dir, nodeConfigName)); err != nil {
		t.Fatal("config not delivered without caps")
	}
	if _, err := os.Stat(filepath.Join(upd, "check-now")); err == nil {
		t.Fatal("check-now from a reply without caps")
	}
	_ = s.Sync(context.Background())
	if len(f.caps) != 1 {
		t.Fatal("caps not held back")
	}
	*now += nodeConfigMaxBackoff + 1
	f.refuse = false
	_ = s.Sync(context.Background())
	if len(f.caps) != 2 {
		t.Fatal("caps not tried again after the hold")
	}
}

// 1.0.14 status shapes: node_removed after device_revoked, and the
// licence lock while the resolve waits for an active licence.
func TestStatusNodeRemovedAndLicenceLock(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	binding := &licensing.Binding{OwnerID: "00000000000000000000000000000001",
		OrderID: "order-A", LicenseID: "license-A", InstanceID: "instance-A"}
	creds, err := connectivity.NewAgentCredentials(filepath.Join(root, "credentials.json"),
		"https://license.example.invalid", "6d7b5f68-69d2-4d27-bb39-2d105a2143ca",
		binding, func() float64 { return 2000000000 })
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(connectivity.NodeRemovedPath(creds.Path), []byte(`{"schema_version":1,"at":2000000000,"code":"device_revoked"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := ComputeLocalStatus(creds, root)
	if err != nil || st.State != "uninitialized" || *st.LockReason != "node_removed" || *st.NextAction != "reinstall" {
		t.Fatalf("removed: %+v %v", st, err)
	}
	if got := st.StatusJSON(); got != `{"state":"uninitialized","connected":false,"lock_reason":"node_removed","next_action":"reinstall"}` {
		t.Fatalf("json %s", got)
	}
	if _, err := creds.Initialize(); err != nil {
		t.Fatal(err)
	}
	if err := creds.Locked(func() error {
		rec, err := creds.Read()
		if err != nil {
			return err
		}
		rec.Set("phase", "rotating")
		rec.Set("refresh", "wi_rt_"+strings.Repeat("b", 32))
		return creds.Write(rec)
	}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(connectivity.RotationResolveStatePath(creds.Path),
		[]byte(`{"version":1,"jkt":"k","attempts":1,"next_at":2000003600,"halted":false,"last":"license_inactive"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	st, err = ComputeLocalStatus(creds, root)
	if err != nil || st.State != "rotating" || *st.LockReason != "license_inactive" || *st.NextAction != "retry_soon" {
		t.Fatalf("licence lock: %+v %v", st, err)
	}
	// 1.0.25: an inactive device is the same retryable lock.
	for _, code := range []string{"device_revoked", "device_expired"} {
		if err := os.WriteFile(connectivity.RotationResolveStatePath(creds.Path),
			[]byte(`{"version":1,"jkt":"k","attempts":1,"next_at":2000000120,"halted":false,"last":"`+code+`"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		st, err = ComputeLocalStatus(creds, root)
		if err != nil || *st.LockReason != "device_inactive" || *st.NextAction != "retry_soon" {
			t.Fatalf("%s: %+v %v", code, st, err)
		}
	}
}
