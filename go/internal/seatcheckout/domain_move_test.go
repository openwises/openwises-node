package seatcheckout

import (
	"context"
	"database/sql"
	"testing"

	_ "modernc.org/sqlite"
)

// After a node hostname move the subscription shows the current name even
// when the directory link still points at the pre-move site row.
func TestInstanceDomainPrefersCurrentHostname(t *testing.T) {
	db, err := sql.Open("sqlite", "file:"+t.TempDir()+"/d.db")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, q := range []string{
		`CREATE TABLE partner_sites(id TEXT PRIMARY KEY, domain TEXT)`,
		`CREATE TABLE instance_directory_links(instance_id TEXT PRIMARY KEY, site_id TEXT)`,
		`INSERT INTO partner_sites VALUES('s-old','nxx127ff8b939398947ea43459e32ea6690.openwises.com')`,
		`INSERT INTO instance_directory_links VALUES('inst-a','s-old')`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	ctx := context.Background()
	c, err := db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	// no delivery table yet: the directory row
	if d, err := instanceDomain(ctx, c, "inst-a"); err != nil || d != "nxx127ff8b939398947ea43459e32ea6690.openwises.com" {
		t.Fatalf("without delivery: %q %v", d, err)
	}
	if _, err := c.ExecContext(ctx, `CREATE TABLE instance_connector_delivery(instance_id TEXT PRIMARY KEY, hostname TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	if _, err := c.ExecContext(ctx, `INSERT INTO instance_connector_delivery VALUES('inst-a','ows127ff8b939398947ea43459e32ea6690.openwises.com')`); err != nil {
		t.Fatal(err)
	}
	if d, err := instanceDomain(ctx, c, "inst-a"); err != nil || d != "ows127ff8b939398947ea43459e32ea6690.openwises.com" {
		t.Fatalf("moved: %q %v", d, err)
	}
}
