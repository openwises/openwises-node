package nodeconfig

// go-centre-94: storage in the workspace report, the node disk episode and
// the centre quota overrides (audited; null = node default, sent once).

import (
	"context"
	"database/sql"
	"strings"
	"testing"

	"openwises/platform/internal/identity"
)

const wsSeatRef = "sco_0123456789abcdef0123456789abcdef"

func TestParseWorkspacesStorageAndDisk(t *testing.T) {
	storage := `,"storage":{"used":858993459,"trash":0,"quota":1073741824,"level":"warn"}`
	seat := strings.Replace(wsSeat, `"missing":[]}`, `"missing":[]`+storage+`}`, 1)
	ok := `{"host_keys":[],"seats":[` + seat + `],"disk":{"total":100,"free":3,"nearly_full":true}}`
	r, err := Parse(wsBody(t, ok))
	if err != nil || r.Workspaces == nil || r.Workspaces.Disk == nil || !r.Workspaces.Disk.NearlyFull || r.Workspaces.Seats[0].Storage == nil ||
		r.Workspaces.Seats[0].Storage.Level != StorageWarn || r.Workspaces.Seats[0].Storage.Quota != 1<<30 {
		t.Fatalf("valid: %+v %v", r, err)
	}
	// Without either key (agents before the node 1.0.30 forward).
	if r, err := Parse(wsBody(t, `{"host_keys":[],"seats":[`+wsSeat+`]}`)); err != nil || r.Workspaces == nil || r.Workspaces.Disk != nil || r.Workspaces.Seats[0].Storage != nil {
		t.Fatalf("plain: %+v %v", r, err)
	}
	for _, bad := range []string{
		strings.Replace(ok, `"level":"warn"`, `"level":"full"`, 1),
		strings.Replace(ok, `"used":858993459`, `"used":-1`, 1),
		strings.Replace(ok, `,"level":"warn"`, ``, 1),
		strings.Replace(ok, `"free":3`, `"free":300`, 1),
		strings.Replace(ok, `"nearly_full":true`, `"nearly_full":1`, 1),
		strings.Replace(ok, `,"disk"`, `,"disks"`, 1),
	} {
		if r, err := Parse(wsBody(t, bad)); err != nil || r.Workspaces != nil {
			t.Fatalf("accepted %s: %v", bad, err)
		}
	}
}

func wsWorld(t *testing.T) (*Service, *sql.DB, func(req *Request) map[string]any) {
	t.Helper()
	path := t.TempDir() + "/ws.db"
	factory := func() (*sql.DB, error) { return sql.Open("sqlite", "file:"+path+"?_pragma=busy_timeout(10000)") }
	db, err := factory()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	table := BuiltinRates()
	now := int64(testNow)
	s := &Service{DB: db, Now: func() int64 { return now }, Origin: "https://openwises.com", Official: func() *RateTable { return table }}
	if err := s.Initialize(); err != nil {
		t.Fatal(err)
	}
	if err := Migrate(db); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`CREATE TABLE IF NOT EXISTS auth_audit(actor TEXT,action TEXT,at INTEGER)`,
		`CREATE TABLE IF NOT EXISTS market_buyers(customer_id TEXT,instance_id TEXT,buyer_ref TEXT,created INTEGER)`,
		`CREATE TABLE IF NOT EXISTS seat_market(seat_ref TEXT PRIMARY KEY,customer_id TEXT,instance_id TEXT,buyer_ref TEXT,reveal_secret TEXT,created INTEGER)`,
		`INSERT INTO market_buyers VALUES('c1','inst-ws','cb_000000000000000000000001',1),('c2','inst-other','cb_000000000000000000000002',1)`,
		`INSERT INTO seat_market VALUES('` + wsSeatRef + `','c1','inst-ws','cb_000000000000000000000001','x',1)`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	store, err := identity.NewStore(identity.StoreConfig{DB: factory, Now: func() int64 { return now },
		LoadAccount: func(c *identity.Conn, uid any) (*identity.Account, error) { return nil, nil },
		Audit:       func(c *identity.Conn, kind, device string, userID any) error { return nil },
		Origin:      "https://openwises.com", SiteID: "a2fdd6c4-455f-4bb4-8c50-e4e6cee2adc5", RateKey: []byte("synthetic-rate-key-only-32-bytes!!"), Profile: identity.InstanceProfile})
	if err != nil {
		t.Fatal(err)
	}
	exchange := func(req *Request) map[string]any {
		t.Helper()
		now++
		var out map[string]any
		if err := store.WithConn(func(c *identity.Conn) error {
			var e error
			out, e = s.Exchange(c, req, now)
			return e
		}); err != nil {
			t.Fatal(err)
		}
		return out
	}
	return s, db, exchange
}

func TestWorkspaceStorageStoredAndDiskEpisode(t *testing.T) {
	s, _, exchange := wsWorld(t)
	report := func(level string, full bool) *Request {
		return &Request{InstanceID: "inst-ws", Workspaces: &Workspaces{HostKeys: []HostKey{}, Seats: []SeatWorkspace{{SeatRef: wsSeatRef, Missing: []string{},
			Storage: &SeatStorage{Used: 900, Trash: 10, Quota: 1000, Level: level}}}, Disk: &WorkspaceDisk{Total: 100, Free: 3, NearlyFull: full}}}
	}
	exchange(report(StorageWarn, false))
	st := s.SeatStorageOf([]string{wsSeatRef})[wsSeatRef]
	if st.Level != StorageWarn || st.Used != 900 || st.Quota != 1000 {
		t.Fatalf("storage %+v", st)
	}
	exchange(report(StorageOver, true))
	d1, _ := s.WorkspaceDiskOf("inst-ws")
	exchange(report(StorageOver, true))
	d2, ok := s.WorkspaceDiskOf("inst-ws")
	if !ok || !d2.NearlyFull || d1.Since != d2.Since || d2.Updated <= d1.Updated {
		t.Fatalf("episode must keep its start: %+v %+v", d1, d2)
	}
	exchange(report(StorageOK, false))
	if d, _ := s.WorkspaceDiskOf("inst-ws"); d.NearlyFull {
		t.Fatalf("cleared: %+v", d)
	}
}

func TestWSQuotaAuditedSentToNewNodesResetOnce(t *testing.T) {
	s, db, exchange := wsWorld(t)
	ctx := context.Background()
	gb := int64(5) << 30
	if err := s.SetWSQuota(ctx, "inst-ws", "cb_000000000000000000000002", &gb, "admin-plane:a@x"); err != ErrWSQuotaRef {
		t.Fatalf("another node's buyer: %v", err)
	}
	bad := WSQuotaMax + 1
	if err := s.SetWSQuota(ctx, "inst-ws", "cb_000000000000000000000001", &bad, "admin-plane:a@x"); err != ErrWSQuotaValue {
		t.Fatalf("too big: %v", err)
	}
	if err := s.SetWSQuota(ctx, "inst-ws", "cb_000000000000000000000001", &gb, "admin-plane:a@x"); err != nil {
		t.Fatal(err)
	}
	var n int
	_ = db.QueryRow(`SELECT count(*) FROM auth_audit WHERE actor='admin-plane:a@x' AND action=?`, "node.ws_quota:inst-ws:cb_000000000000000000000001:5368709120").Scan(&n)
	if n != 1 {
		t.Fatal("set not audited")
	}
	cfg := func(applied int64) (map[string]any, int64) {
		out := exchange(&Request{InstanceID: "inst-ws", AppliedRev: applied})
		c, _ := out["config"].(map[string]any)
		return c, out["rev"].(int64)
	}
	// An old (unknown) node never gets the key.
	c, _ := cfg(0)
	if _, has := c["ws_quotas"]; has {
		t.Fatalf("old node got ws_quotas: %v", c)
	}
	if _, err := db.Exec(`INSERT INTO node_release(instance_id,version,updated) VALUES('inst-ws',?,1)`, WSQuotaNodeVersion); err != nil {
		t.Fatal(err)
	}
	c, rev := cfg(0)
	list, _ := c["ws_quotas"].([]any)
	if len(list) != 1 || list[0].(map[string]any)["quota_bytes"] != gb || list[0].(map[string]any)["buyer_ref"] != "cb_000000000000000000000001" {
		t.Fatalf("new node: %v", c)
	}
	// null = back to the node default: sent as null, audited.
	if err := s.SetWSQuota(ctx, "inst-ws", "cb_000000000000000000000001", nil, "admin-plane:a@x"); err != nil {
		t.Fatal(err)
	}
	_ = db.QueryRow(`SELECT count(*) FROM auth_audit WHERE action=?`, "node.ws_quota:inst-ws:cb_000000000000000000000001:default").Scan(&n)
	if n != 1 {
		t.Fatal("reset not audited")
	}
	c, rev = cfg(rev)
	list, _ = c["ws_quotas"].([]any)
	if c == nil || len(list) != 1 || list[0].(map[string]any)["quota_bytes"] != nil {
		t.Fatalf("reset on the wire: %v", c)
	}
	// The node applied it: the reset leaves the document.
	cfg(rev)
	c, _ = cfg(rev)
	if c == nil {
		// unchanged rev: ask the doc directly
		out := exchange(&Request{InstanceID: "inst-ws", AppliedRev: 0})
		c, _ = out["config"].(map[string]any)
	}
	if _, has := c["ws_quotas"]; has {
		t.Fatalf("applied reset still sent: %v", c)
	}
	if len(s.WSQuotasOf("inst-ws")) != 0 {
		t.Fatal("reset row kept after apply")
	}
}
