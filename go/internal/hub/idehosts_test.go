package hub

import (
	"errors"
	"strings"
	"testing"

	"openwises/platform/internal/nodeconfig"
)

type ideProvider struct {
	cw02Provider
	synced [][]string
	err    error
}

func (p *ideProvider) SyncIDEHosts(allocation string, labels []string) error {
	p.synced = append(p.synced, labels)
	return p.err
}

func TestBrokerSyncIDE(t *testing.T) {
	w := newCW02World(t, "tunnel")
	prov := &ideProvider{}
	broker, err := NewTunnelBroker(w.svc, w.broker.A, w.broker.Reports, prov, "", true)
	if err != nil {
		t.Fatal(err)
	}
	db := broker.A.DB()
	if _, err := db.Exec(nodeconfig.IDEHostsSchema); err != nil {
		t.Fatal(err)
	}
	fa := broker.A.(*fakeAccounts)
	a := "ide-" + strings.Repeat("a", 24)
	report := func(hosts string, digest string) {
		t.Helper()
		if _, err := db.Exec(`INSERT INTO node_ide_hosts(instance_id,hosts,digest,updated) VALUES('inst-1',?,?,1)
ON CONFLICT(instance_id) DO UPDATE SET hosts=excluded.hosts,digest=excluded.digest,attempts=0,next_at=0`, hosts, digest); err != nil {
			t.Fatal(err)
		}
	}
	report(`["`+a+`"]`, "d1")

	// No usable connector delivery yet: nothing is synced, looked at again later.
	if n, err := broker.SyncIDE(5); err != nil || n != 0 || len(prov.synced) != 0 {
		t.Fatalf("not ready: %d %v %v", n, err, prov.synced)
	}
	var nextAt int64
	db.QueryRow(`SELECT next_at FROM node_ide_hosts`).Scan(&nextAt)
	if nextAt != fa.now+ideNotReadyWait {
		t.Fatalf("next_at = %d", nextAt)
	}

	if _, err := broker.Ensure(map[string]any{"instance_id": "inst-1", "owner_id": "owner-1", "hostname": w.host}, "op"); err != nil {
		t.Fatal(err)
	}
	fa.now = nextAt
	if n, err := broker.SyncIDE(5); err != nil || n != 1 || len(prov.synced) != 1 || prov.synced[0][0] != a {
		t.Fatalf("sync: %d %v %v", n, err, prov.synced)
	}
	// Converged: nothing more to do.
	if n, _ := broker.SyncIDE(5); n != 0 || len(prov.synced) != 1 {
		t.Fatalf("repeat synced again: %v", prov.synced)
	}

	// Provider failure backs off and keeps the set pending.
	report(`[]`, "d2")
	prov.err = errors.New("provider_unavailable")
	if n, _ := broker.SyncIDE(5); n != 0 || len(prov.synced) != 2 {
		t.Fatalf("failure: %v", prov.synced)
	}
	var attempts int64
	db.QueryRow(`SELECT attempts,next_at FROM node_ide_hosts`).Scan(&attempts, &nextAt)
	if attempts != 1 || nextAt != fa.now+60 {
		t.Fatalf("backoff %d %d", attempts, nextAt)
	}
	if n, _ := broker.SyncIDE(5); n != 0 || len(prov.synced) != 2 {
		t.Fatal("retried before back-off")
	}
	prov.err = nil
	fa.now = nextAt
	if n, _ := broker.SyncIDE(5); n != 1 || len(prov.synced[2]) != 0 {
		t.Fatalf("after backoff: %v", prov.synced)
	}

	// Suspend (withdraw / revoke) marks the set for a fresh sync.
	report(`["`+a+`"]`, "d3")
	if n, _ := broker.SyncIDE(5); n != 1 {
		t.Fatal("d3 not synced")
	}
	if err := broker.Suspend("inst-1", "owner-1"); err != nil {
		t.Fatal(err)
	}
	var applied string
	db.QueryRow(`SELECT applied_digest FROM node_ide_hosts`).Scan(&applied)
	if applied != "" || prov.disable != 1 {
		t.Fatalf("suspend: applied=%q disable=%d", applied, prov.disable)
	}
	// Suspended delivery is unusable: no sync until the tunnel is back.
	before := len(prov.synced)
	if n, _ := broker.SyncIDE(5); n != 0 || len(prov.synced) != before {
		t.Fatal("synced a suspended node")
	}

	// Withdrawn consent: never synced even with a usable delivery row.
	if _, err := db.Exec(`UPDATE instance_connector_delivery SET usable=1`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`UPDATE instance_network_policy SET allowed=0`); err != nil {
		t.Fatal(err)
	}
	fa.now += ideNotReadyWait
	if n, _ := broker.SyncIDE(5); n != 0 || len(prov.synced) != before {
		t.Fatal("synced without consent")
	}

	// A provider without the IDE surface and a missing table are no-ops.
	plain, _ := NewTunnelBroker(w.svc, w.broker.A, w.broker.Reports, &cw02Provider{}, "", true)
	if n, err := plain.SyncIDE(5); n != 0 || err != nil {
		t.Fatal("plain provider synced")
	}
	if _, err := db.Exec(`DROP TABLE node_ide_hosts`); err != nil {
		t.Fatal(err)
	}
	if n, err := broker.SyncIDE(5); n != 0 || err != nil {
		t.Fatalf("missing table: %v", err)
	}
}

type ideSyncCounter struct{ n int }

func (c *ideSyncCounter) SyncIDE(limit int) (int, error) {
	c.n++
	if c.n == 2 {
		panic("boom")
	}
	return 0, errors.New("x")
}

func TestSchedulerTicksIDE(t *testing.T) {
	w := newCW02World(t, "tunnel")
	reports := w.broker.Reports
	s := &ProviderScheduler{Reports: reports, Registry: w.reg, Tunnel: w.broker, Enabled: true}
	c := &ideSyncCounter{}
	s.IDE = c
	for i := 0; i < 3; i++ {
		if _, err := s.Tick(1); err != nil {
			t.Fatal(err)
		}
	}
	if c.n != 3 {
		t.Fatalf("ide steps = %d", c.n)
	}
}
