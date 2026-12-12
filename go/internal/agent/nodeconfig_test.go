package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"openwises/platform/internal/nodeconnectivity"
)

type fakeNodeConfigSender struct {
	fakeOrdersSender
	applied []int64
	usage   [][]connectivity.SeatUsage
	ws      []*connectivity.SeatWorkspaces
	cfg     func(applied int64) (*connectivity.NodeConfigReply, error)
	// refuseWS answers a request carrying workspaces with this status.
	refuseWS int
}

func (f *fakeNodeConfigSender) ExchangeNodeConfig(_ context.Context, applied int64, usage []connectivity.SeatUsage, ws *connectivity.SeatWorkspaces) (*connectivity.NodeConfigReply, error) {
	f.applied = append(f.applied, applied)
	f.usage = append(f.usage, usage)
	f.ws = append(f.ws, ws)
	if ws != nil && f.refuseWS != 0 {
		return nil, &connectivity.StatusError{Status: f.refuseWS}
	}
	return f.cfg(applied)
}

func nodeDocRecord(t *testing.T) *connectivity.Record {
	t.Helper()
	v, err := connectivity.ParseOrderedJSON([]byte(`{"schema_version":1,"instance_id":"inst-1","center":"https://openwises.com","admin_sso":{"secret":"` +
		strings.Repeat("ab", 32) + `"},"plans":[],"prices":{"models":{},"prefixes":{}}}`))
	if err != nil {
		t.Fatal(err)
	}
	return v.(*connectivity.Record)
}

func TestOrdersSyncNodeConfig(t *testing.T) {
	dir := t.TempDir()
	now := float64(time.Now().Unix())
	doc := nodeDocRecord(t)
	f := &fakeNodeConfigSender{fakeOrdersSender: fakeOrdersSender{reply: func([]connectivity.OrderAck) *connectivity.OrdersReply {
		return &connectivity.OrdersReply{InstanceID: "inst-1"}
	}}}
	f.cfg = func(applied int64) (*connectivity.NodeConfigReply, error) {
		if applied == 5 {
			return &connectivity.NodeConfigReply{Rev: 5}, nil
		}
		return &connectivity.NodeConfigReply{Rev: 5, Config: doc}, nil
	}
	s := &OrdersSync{Dir: dir, Sender: f, Clock: func() float64 { return now }}
	if err := s.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, nodeConfigName))
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		SchemaVersion int            `json:"schema_version"`
		Rev           int64          `json:"rev"`
		Config        map[string]any `json:"config"`
	}
	if err := json.Unmarshal(raw, &got); err != nil || got.SchemaVersion != 1 || got.Rev != 5 || got.Config["center"] != "https://openwises.com" {
		t.Fatalf("hand-off %s %v", raw, err)
	}
	if st, _ := os.Stat(filepath.Join(dir, nodeConfigName)); st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", st.Mode())
	}
	if f.applied[0] != 0 || f.usage[0] != nil {
		t.Fatalf("first exchange: %v %v", f.applied, f.usage)
	}
	// The web applied it and reports usage: both are sent.
	_ = os.WriteFile(filepath.Join(dir, nodeConfigAppliedName), []byte(`{"schema_version":1,"rev":5}`), 0o600)
	seat := "sco_" + strings.Repeat("2", 32)
	_ = os.WriteFile(filepath.Join(dir, nodeUsageName), []byte(`{"schema_version":1,"seats":[{"seat_ref":"`+seat+`","usage":{"claude":{"h5":40,"week":12}}}]}`), 0o600)
	if err := s.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if f.applied[1] != 5 || len(f.usage[1]) != 1 || f.usage[1][0].Usage["claude"] != [2]int64{40, 12} {
		t.Fatalf("second exchange: %v %v", f.applied, f.usage)
	}
	// Invalid or stale usage is not sent.
	_ = os.WriteFile(filepath.Join(dir, nodeUsageName), []byte(`{"schema_version":1,"seats":[{"seat_ref":"x","usage":{}}]}`), 0o600)
	_ = s.Sync(context.Background())
	if f.usage[2] != nil {
		t.Fatal("invalid usage sent")
	}
	_ = os.WriteFile(filepath.Join(dir, nodeUsageName), []byte(`{"schema_version":1,"seats":[]}`), 0o600)
	old := time.Unix(int64(now)-3600, 0)
	_ = os.Chtimes(filepath.Join(dir, nodeUsageName), old, old)
	_ = s.Sync(context.Background())
	if f.usage[3] != nil {
		t.Fatal("stale usage sent")
	}
	// A centre without the endpoint: asked again after 30 minutes; the
	// orders poll still succeeds.
	f.cfg = func(int64) (*connectivity.NodeConfigReply, error) {
		return nil, &connectivity.StatusError{Status: 404, Code: "not_found"}
	}
	n := len(f.applied)
	if err := s.Sync(context.Background()); err != nil || s.CurrentState() != "synced" {
		t.Fatalf("orders affected: %v %s", err, s.CurrentState())
	}
	_ = s.Sync(context.Background())
	if len(f.applied) != n+1 {
		t.Fatalf("404 not backed off: %d", len(f.applied)-n)
	}
	now += nodeConfigMaxBackoff + 1
	_ = s.Sync(context.Background())
	if len(f.applied) != n+2 {
		t.Fatal("not retried after the backoff")
	}
}

// A sender without node-config support (older transport) keeps the
// orders poll unchanged.
func TestOrdersSyncWithoutNodeConfigSender(t *testing.T) {
	dir := t.TempDir()
	f := &fakeOrdersSender{reply: func([]connectivity.OrderAck) *connectivity.OrdersReply {
		return &connectivity.OrdersReply{InstanceID: "i"}
	}}
	s := &OrdersSync{Dir: dir, Sender: f}
	if err := s.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, nodeConfigName)); !os.IsNotExist(err) {
		t.Fatal("node-config written without a sender")
	}
}

func TestOrdersSyncNodeConfigWorkspaces(t *testing.T) {
	dir := t.TempDir()
	now := float64(time.Now().Unix())
	f := &fakeNodeConfigSender{fakeOrdersSender: fakeOrdersSender{reply: func([]connectivity.OrderAck) *connectivity.OrdersReply {
		return &connectivity.OrdersReply{InstanceID: "inst-1"}
	}}}
	f.cfg = func(int64) (*connectivity.NodeConfigReply, error) { return &connectivity.NodeConfigReply{Rev: 1}, nil }
	s := &OrdersSync{Dir: dir, Sender: f, Clock: func() float64 { return now }}
	seat := "sco_" + strings.Repeat("3", 32)
	report := `{"schema_version":1,"generated_at":1,"host_keys":[{"type":"ssh-ed25519","sha256":"SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU"}],` +
		`"seats":[{"seat_ref":"` + seat + `","ssh":{"host":"ssh.node.example","port":22,"username":"u_mk_333333333333"},"public_key_fingerprint":"",` +
		`"workspace":"/home/u_mk_333333333333/workspace","missing":["ssh_public_key_missing"]}]}`
	write := func(body string) {
		if err := os.WriteFile(filepath.Join(dir, nodeWorkspacesName), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	sync := func() {
		s.cfgNextTry = 0
		if err := s.Sync(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	// No file: nothing.
	sync()
	if f.ws[len(f.ws)-1] != nil {
		t.Fatal("workspaces without a file")
	}
	write(report)
	sync()
	ws := f.ws[len(f.ws)-1]
	if ws == nil || len(ws.Seats) != 1 || ws.Seats[0].Username != "u_mk_333333333333" || ws.Seats[0].Port != 22 || len(ws.HostKeys) != 1 {
		t.Fatalf("forwarded %+v", ws)
	}
	// Invalid or unknown-field files send nothing.
	for _, bad := range []string{strings.Replace(report, `"port":22`, `"port":70000`, 1), strings.Replace(report, `"generated_at":1,`, `"generated_at":1,"x":1,`, 1), "{"} {
		write(bad)
		sync()
		if f.ws[len(f.ws)-1] != nil {
			t.Fatalf("sent invalid %s", bad)
		}
	}
	// Stale: nothing.
	write(report)
	old := time.Now().Add(-20 * time.Minute)
	_ = os.Chtimes(filepath.Join(dir, nodeWorkspacesName), old, old)
	sync()
	if f.ws[len(f.ws)-1] != nil {
		t.Fatal("stale report sent")
	}
	// An older centre refuses the key: the exchange is repeated without
	// it at once, and no report is attached for 30 minutes.
	write(report)
	f.refuseWS = 400
	n := len(f.ws)
	sync()
	if len(f.ws) != n+2 || f.ws[n] == nil || f.ws[n+1] != nil {
		t.Fatalf("fallback %d %v", len(f.ws)-n, f.ws[n:])
	}
	sync()
	if f.ws[len(f.ws)-1] != nil || len(f.ws) != n+3 {
		t.Fatal("report attached during the hold")
	}
	now += nodeConfigMaxBackoff + 1
	f.refuseWS = 0
	write(report)
	fresh := time.Unix(int64(now), 0)
	_ = os.Chtimes(filepath.Join(dir, nodeWorkspacesName), fresh, fresh)
	sync()
	if f.ws[len(f.ws)-1] == nil {
		t.Fatal("report not resumed after the hold")
	}
}

type fakeIDESender struct {
	fakeNodeConfigSender
	ide       [][]string
	refuseIDE int
}

func (f *fakeIDESender) ExchangeNodeConfigIDE(ctx context.Context, applied int64, usage []connectivity.SeatUsage, ws *connectivity.SeatWorkspaces, ide []string) (*connectivity.NodeConfigReply, error) {
	f.ide = append(f.ide, ide)
	if ide != nil && f.refuseIDE != 0 {
		f.applied = append(f.applied, applied)
		return nil, &connectivity.StatusError{Status: f.refuseIDE}
	}
	return f.fakeNodeConfigSender.ExchangeNodeConfig(ctx, applied, usage, ws)
}

func (f *fakeIDESender) ExchangeNodeConfig(ctx context.Context, applied int64, usage []connectivity.SeatUsage, ws *connectivity.SeatWorkspaces) (*connectivity.NodeConfigReply, error) {
	f.ide = append(f.ide, nil)
	return f.fakeNodeConfigSender.ExchangeNodeConfig(ctx, applied, usage, ws)
}

func TestOrdersSyncNodeConfigIDEHosts(t *testing.T) {
	dir := t.TempDir()
	now := float64(time.Now().Unix())
	f := &fakeIDESender{fakeNodeConfigSender: fakeNodeConfigSender{fakeOrdersSender: fakeOrdersSender{reply: func([]connectivity.OrderAck) *connectivity.OrdersReply {
		return &connectivity.OrdersReply{InstanceID: "inst-1"}
	}}}}
	f.cfg = func(applied int64) (*connectivity.NodeConfigReply, error) {
		return &connectivity.NodeConfigReply{Rev: 1}, nil
	}
	s := &OrdersSync{Dir: dir, Sender: f, Clock: func() float64 { return now }}
	a := "ide-" + strings.Repeat("a", 24)
	write := func(body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, nodeIDEHostsName), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	last := func() []string { return f.ide[len(f.ide)-1] }

	// No file: nothing sent (the centre keeps what it has).
	if err := s.Sync(context.Background()); err != nil || last() != nil {
		t.Fatalf("no file: %v %v", err, f.ide)
	}
	write(`{"schema_version":1,"generated_at":1,"hosts":["` + a + `"]}`)
	if err := s.Sync(context.Background()); err != nil || len(last()) != 1 || last()[0] != a {
		t.Fatalf("report: %v %v", err, f.ide)
	}
	write(`{"schema_version":1,"generated_at":1,"hosts":[]}`)
	if s.Sync(context.Background()); last() == nil || len(last()) != 0 {
		t.Fatalf("empty report must be sent: %v", f.ide)
	}
	for _, bad := range []string{`{"schema_version":2,"hosts":[]}`, `{"schema_version":1,"hosts":["ide-x"]}`, `{"schema_version":1}`, `{"schema_version":1,"hosts":[],"x":1}`, `nope`} {
		write(bad)
		if s.Sync(context.Background()); last() != nil {
			t.Fatalf("invalid %s sent: %v", bad, last())
		}
	}
	// Stale report: not sent.
	write(`{"schema_version":1,"generated_at":1,"hosts":["` + a + `"]}`)
	old := time.Now().Add(-time.Hour)
	os.Chtimes(filepath.Join(dir, nodeIDEHostsName), old, old)
	if s.Sync(context.Background()); last() != nil {
		t.Fatal("stale report sent")
	}
	// An older centre refuses the key: the exchange is repeated without
	// it, and no IDE report is sent for 30 minutes.
	os.Chtimes(filepath.Join(dir, nodeIDEHostsName), time.Now(), time.Now())
	f.refuseIDE = 400
	n := len(f.ide)
	if err := s.Sync(context.Background()); err != nil {
		t.Fatalf("fallback: %v", err)
	}
	if len(f.ide) != n+2 || f.ide[n] == nil || f.ide[n+1] != nil {
		t.Fatalf("fallback calls: %v", f.ide[n:])
	}
	if s.Sync(context.Background()); len(f.ide) != n+3 || last() != nil {
		t.Fatalf("held: %v", f.ide[n:])
	}
	now += nodeConfigMaxBackoff + 1
	f.refuseIDE = 0
	os.Chtimes(filepath.Join(dir, nodeIDEHostsName), time.Unix(int64(now), 0), time.Unix(int64(now), 0))
	if s.Sync(context.Background()); last() == nil {
		t.Fatal("not resumed after the hold")
	}
}

// Node 1.0.32: the web adds per-seat "storage" and the node "disk" to
// workspaces.json (node 1.0.30); the agent forwards them. An invalid or
// unknown-key storage/disk part is left out; the rest is still sent.
func TestOrdersSyncWorkspacesForwardStorageAndDisk(t *testing.T) {
	dir := t.TempDir()
	now := float64(time.Now().Unix())
	f := &fakeNodeConfigSender{fakeOrdersSender: fakeOrdersSender{reply: func([]connectivity.OrderAck) *connectivity.OrdersReply {
		return &connectivity.OrdersReply{InstanceID: "inst-1"}
	}}}
	f.cfg = func(int64) (*connectivity.NodeConfigReply, error) { return &connectivity.NodeConfigReply{Rev: 1}, nil }
	s := &OrdersSync{Dir: dir, Sender: f, Clock: func() float64 { return now }}
	seat := "sco_" + strings.Repeat("3", 32)
	mk := func(storage, disk string) string {
		return `{"schema_version":1,"generated_at":1,"host_keys":[],"seats":[{"seat_ref":"` + seat +
			`","ssh":{"host":"","port":22,"username":"u_mk_333333333333"},"public_key_fingerprint":"","workspace":"/home/u_mk_333333333333/workspace","missing":[]` +
			storage + `}]` + disk + `}`
	}
	run := func(body string) *connectivity.SeatWorkspaces {
		if err := os.WriteFile(filepath.Join(dir, nodeWorkspacesName), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		s.cfgNextTry = 0
		if err := s.Sync(context.Background()); err != nil {
			t.Fatal(err)
		}
		return f.ws[len(f.ws)-1]
	}
	ws := run(mk(`,"storage":{"used":5,"quota":100,"trash":1,"level":"warn"}`, `,"disk":{"total":900,"free":30,"nearly_full":true}`))
	if ws == nil || ws.Seats[0].Storage == nil || *ws.Seats[0].Storage != (connectivity.SeatStorage{Used: 5, Trash: 1, Quota: 100, Level: "warn"}) ||
		ws.Disk == nil || *ws.Disk != (connectivity.WorkspaceDisk{Total: 900, Free: 30, NearlyFull: true}) {
		t.Fatalf("not forwarded %+v", ws)
	}
	for _, c := range [][2]string{
		{`,"storage":{"used":5,"quota":100,"trash":1,"level":"warn","path":"/var/lib/openwises/ws/x"}`, `,"disk":{"total":900,"free":30,"nearly_full":false,"mount":"/"}`},
		{`,"storage":{"used":-5,"quota":100,"trash":1,"level":"warn"}`, `,"disk":{"total":9,"free":30,"nearly_full":false}`},
		{`,"storage":{"used":5,"trash":1,"level":"warn"}`, `,"disk":{"total":900,"free":30}`},
		{`,"storage":{"used":5,"quota":100,"trash":1,"level":"bad"}`, `,"disk":"x"`},
	} {
		ws = run(mk(c[0], c[1]))
		if ws == nil || len(ws.Seats) != 1 || ws.Seats[0].Storage != nil || ws.Disk != nil {
			t.Fatalf("bad part forwarded or report dropped %v: %+v", c, ws)
		}
	}
	if ws = run(mk("", "")); ws == nil || ws.Seats[0].Storage != nil || ws.Disk != nil {
		t.Fatalf("plain report %+v", ws)
	}
}
