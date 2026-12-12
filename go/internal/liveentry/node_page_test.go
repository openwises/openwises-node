package liveentry

import (
	"context"
	"fmt"
	"testing"
	"time"

	"openwises/platform/internal/nodeconfig"
)

func nodePageFixture(t *testing.T, nodes int) (nodeAdmin, int64) {
	t.Helper()
	a := nodeSeatAccounts(t)
	n := nodeAdmin{accounts: a, hub: func() *HubAssembly { return nil }}
	db := a.DB()
	now := a.Now()
	for _, s := range []string{
		nodeconfig.NodeNumberSchema,
		`CREATE TABLE IF NOT EXISTS instance_connector_delivery(instance_id TEXT PRIMARY KEY,owner_id TEXT,device_id TEXT,hostname TEXT,tunnel_id TEXT,envelope TEXT,usable INTEGER,updated_at INTEGER)`,
		`CREATE TABLE IF NOT EXISTS partner_sites(id TEXT PRIMARY KEY,owner TEXT NOT NULL,domain TEXT UNIQUE NOT NULL,country TEXT NOT NULL,enabled INTEGER NOT NULL DEFAULT 1,deployed INTEGER NOT NULL DEFAULT 0,updated INTEGER NOT NULL,city TEXT NOT NULL DEFAULT '',city_en TEXT NOT NULL DEFAULT '')`,
	} {
		if _, err := db.Exec(s); err != nil {
			t.Fatal(err)
		}
	}
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	countries := []string{"VN", "JP", "SG", "US", "DE"}
	for i := 2; i <= nodes; i++ {
		id := fmt.Sprintf("inst-%d", i)
		host := fmt.Sprintf("ows%06d.example.invalid", i)
		seen := now - int64(i%7)*600
		if i%11 == 0 {
			seen = 0
		}
		for _, q := range []struct {
			s    string
			args []any
		}{
			{`INSERT INTO instance_registrations(issuer,site_id,instance_id,device_id,owner_id,order_id,license_id,binding_revision,last_issued_at) VALUES('i','s',?,?,'owner-1','o','l',1,?)`, []any{id, "d" + id, seen}},
			{`INSERT INTO node_numbers(instance_id,node_no,assigned_at) VALUES(?,?,1)`, []any{id, i}},
			{`INSERT INTO instance_connector_delivery(instance_id,owner_id,device_id,hostname,tunnel_id,envelope,usable,updated_at) VALUES(?,'owner-1','d',?,'t','{}',1,1)`, []any{id, host}},
			{`INSERT INTO partner_sites(id,owner,domain,country,enabled,updated,city,city_en) VALUES(?,'owner-1',?,?,1,1,?,?)`, []any{"ps" + id, host, countries[i%5], "城" + id, "City " + id}},
		} {
			if _, err := tx.Exec(q.s, q.args...); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	for _, s := range NodePageIndexes {
		_, _ = db.Exec(s)
	}
	return n, now
}

func TestNodePageFiltersAndNumbers(t *testing.T) {
	n, _ := nodePageFixture(t, 40)
	ctx := context.Background()
	r, err := n.Perform(ctx, "page", map[string]any{"q": "#12", "offset": int64(0), "limit": int64(50)}, "admin")
	if err != nil || r["total"] != int64(1) || r["rows"].([]any)[0].(map[string]any)["instance"] != "inst-12" {
		t.Fatalf("number jump %v %v", r, err)
	}
	r, _ = n.Perform(ctx, "page", map[string]any{"status": "never", "offset": int64(0), "limit": int64(50)}, "admin")
	if r["total"] != int64(3) { // 11, 22, 33
		t.Fatalf("never online %v", r["total"])
	}
	r, _ = n.Perform(ctx, "page", map[string]any{"country": "JP", "sort": "number", "dir": "desc", "offset": int64(0), "limit": int64(5)}, "admin")
	rows := r["rows"].([]any)
	if len(rows) != 5 || rows[0].(map[string]any)["country"] != "JP" || rows[0].(map[string]any)["node_no"].(int64) < rows[1].(map[string]any)["node_no"].(int64) {
		t.Fatalf("country sort %v", rows)
	}
	if _, err := n.Perform(ctx, "page", map[string]any{"sort": "password", "offset": int64(0), "limit": int64(5)}, "admin"); err == nil {
		t.Fatal("bad sort accepted")
	}
}

// 5,000 nodes: one page under 300 ms server time (Kris 2026-11-21).
func TestNodePage5000(t *testing.T) {
	if testing.Short() {
		t.Skip("perf")
	}
	n, _ := nodePageFixture(t, 5000)
	ctx := context.Background()
	for _, p := range []map[string]any{
		{"offset": int64(0), "limit": int64(50)},
		{"q": "city inst-4", "sort": "seen", "dir": "desc", "offset": int64(0), "limit": int64(50)},
		{"status": "offline", "sort": "free", "offset": int64(1000), "limit": int64(50)},
	} {
		start := time.Now()
		r, err := n.Perform(ctx, "page", p, "admin")
		el := time.Since(start)
		if err != nil || len(r["rows"].([]any)) == 0 {
			t.Fatalf("page %v: %v", p, err)
		}
		t.Logf("page %v: %s, total %v", p, el, r["total"])
		if el > 300*time.Millisecond && !raceEnabled {
			t.Fatalf("too slow: %s", el)
		}
	}
}
