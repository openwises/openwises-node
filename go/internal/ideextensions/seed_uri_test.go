package ideextensions

import (
	"bytes"
	"context"
	"database/sql"
	"net/url"
	"os"
	"path/filepath"
	"testing"
)

// Q41.a.R1 regression: a legal HOME name containing URI punctuation must seed
// exactly its own state.vscdb; a control database at the path the raw string
// would have been truncated to must stay byte-for-byte unchanged.
func TestSeedDisabledAtLegalURIPunctuationInPath(t *testing.T) {
	for _, name := range []string{"ctl.db?mode=memory&_pragma=x", "ctl.db#frag", "pct%41dir"} {
		t.Run(name, func(t *testing.T) {
			base := t.TempDir()
			home := filepath.Join(base, name)
			storage := filepath.Join(home, ".local/share/code-server/User/globalStorage")
			if err := os.MkdirAll(filepath.Dir(storage), 0o755); err != nil {
				t.Fatal(err)
			}
			control := filepath.Join(base, "ctl.db")
			cdb, err := sql.Open("sqlite", (&url.URL{Scheme: "file", Path: control}).String())
			if err != nil {
				t.Fatal(err)
			}
			if _, err := cdb.Exec(`CREATE TABLE ItemTable(key TEXT UNIQUE, value BLOB); INSERT INTO ItemTable VALUES('control','1')`); err != nil {
				t.Fatal(err)
			}
			if err := cdb.Close(); err != nil {
				t.Fatal(err)
			}
			before, err := os.ReadFile(control)
			if err != nil {
				t.Fatal(err)
			}
			if err := SeedDisabledAt(context.Background(), home); err != nil {
				t.Fatal(err)
			}
			after, err := os.ReadFile(control)
			if err != nil || !bytes.Equal(before, after) {
				t.Fatal("control database changed: the path was truncated into another database")
			}
			state := filepath.Join(storage, "state.vscdb")
			sdb, err := sql.Open("sqlite", (&url.URL{Scheme: "file", Path: state, RawQuery: "mode=ro"}).String())
			if err != nil {
				t.Fatal(err)
			}
			defer sdb.Close()
			var n int
			if err := sdb.QueryRow(`SELECT count(*) FROM ItemTable WHERE key IN (?, ?)`, keyDisabled, keyViews).Scan(&n); err != nil || n != 2 {
				t.Fatalf("intended state file rows = %d %v", n, err)
			}
			if modeOf(t, state) != "0o600" {
				t.Fatalf("state mode %s", modeOf(t, state))
			}
		})
	}
}
