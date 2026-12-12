package directory

import (
	"strings"
	"testing"
)

// B2: permanent #number on /network cards; never-online nodes hidden when
// the assembly asks for it.
func TestNetworkNumbersAndNeverOnline(t *testing.T) {
	d, fa := offersDirectory(t)
	for _, q := range []string{
		`CREATE TABLE IF NOT EXISTS node_numbers(instance_id TEXT PRIMARY KEY,node_no INTEGER NOT NULL UNIQUE,assigned_at INTEGER NOT NULL)`,
		`CREATE TABLE IF NOT EXISTS instance_connector_delivery(instance_id TEXT PRIMARY KEY,hostname TEXT)`,
		`INSERT INTO node_numbers VALUES('inst-vn',12,1)`,
		`INSERT INTO instance_connector_delivery VALUES('inst-vn','nodevn.example.com')`,
	} {
		if _, err := fa.DB().Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	out, err := d.Render("zh", RenderOpts{Continent: "AS"})
	if err != nil || !strings.Contains(out, `<span class="nc-no">#12</span>`) {
		t.Fatalf("number missing")
	}
	if d.NodeNumbersByDomain()["nodevn.example.com"] != 12 {
		t.Fatal("number map")
	}
	// A listed node without any heartbeat disappears when hiding is on.
	if err := d.Deployed("site-x", "owner-uid", "never.example.com", "VN"); err != nil {
		t.Fatal(err)
	}
	if out, _ := d.Render("zh", RenderOpts{Continent: "AS"}); !strings.Contains(out, "never.example.com") {
		t.Fatal("fixture node should show without hiding")
	}
	d.HideNeverOnline = true
	if out, _ := d.Render("zh", RenderOpts{Continent: "AS"}); strings.Contains(out, "never.example.com") || !strings.Contains(out, "#12") {
		t.Fatal("never-online node not hidden")
	}
}
