package storage

import (
	"crypto/md5"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"testing"
)

// Stock-format compatibility: the sample database under
// fixtures/storage was produced by the current Python implementation
// (desktop_store Store.initialize + set_site_allowed, synthetic rows).
// The Go side must open that existing format read-only, read every row
// back exactly, and leave the file byte-unchanged — user-side installs
// keep their .db files across the migration (plan section 2.3).

type legacyManifest struct {
	Tables map[string]struct {
		Columns []struct {
			Name    string `json:"name"`
			Type    string `json:"type"`
			NotNull int    `json:"notnull"`
			Pk      int    `json:"pk"`
		} `json:"columns"`
		Rows []map[string]any `json:"rows"`
	} `json:"tables"`
}

func fileMD5(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	sum := md5.Sum(raw)
	return hex.EncodeToString(sum[:])
}

func TestLegacyDesktopStoreSampleReadOnly(t *testing.T) {
	dir := filepath.Join("..", "..", "fixtures", "storage")
	dbPath := filepath.Join(dir, "desktop_store_sample.db")
	raw, err := os.ReadFile(filepath.Join(dir, "desktop_store_manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	var manifest legacyManifest
	if err := json.Unmarshal(raw, &manifest); err != nil {
		t.Fatal(err)
	}
	before := fileMD5(t, dbPath)

	db, err := sql.Open("sqlite", "file:"+dbPath+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	var integrity string
	if err := db.QueryRow("PRAGMA integrity_check").Scan(&integrity); err != nil {
		t.Fatal(err)
	}
	if integrity != "ok" {
		t.Fatalf("integrity_check: %s", integrity)
	}

	// The opened database carries exactly the manifest's tables.
	rows, err := db.Query("SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'desktop_%' ORDER BY name")
	if err != nil {
		t.Fatal(err)
	}
	var gotTables []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatal(err)
		}
		gotTables = append(gotTables, name)
	}
	rows.Close()
	var wantTables []string
	for name := range manifest.Tables {
		wantTables = append(wantTables, name)
	}
	sort.Strings(wantTables)
	if !reflect.DeepEqual(gotTables, wantTables) {
		t.Fatalf("tables: got %v want %v", gotTables, wantTables)
	}

	for _, name := range wantTables {
		t.Run(name, func(t *testing.T) {
			want := manifest.Tables[name]
			// Schema as Python created it == schema as Go reads it.
			prows, err := db.Query("PRAGMA table_info(" + name + ")")
			if err != nil {
				t.Fatal(err)
			}
			type colInfo struct {
				name, typ   string
				notnull, pk int
			}
			var gotCols []colInfo
			for prows.Next() {
				var cid int
				var c colInfo
				var dflt any
				if err := prows.Scan(&cid, &c.name, &c.typ, &c.notnull, &dflt, &c.pk); err != nil {
					t.Fatal(err)
				}
				gotCols = append(gotCols, c)
			}
			prows.Close()
			if len(gotCols) != len(want.Columns) {
				t.Fatalf("columns: got %v want %v", gotCols, want.Columns)
			}
			colNames := make([]string, len(gotCols))
			for i, c := range gotCols {
				w := want.Columns[i]
				if c.name != w.Name || c.typ != w.Type || c.notnull != w.NotNull || c.pk != w.Pk {
					t.Fatalf("column %d: got %+v want %+v", i, c, w)
				}
				colNames[i] = c.name
			}
			// Every seeded row reads back exactly.
			rrows, err := db.Query("SELECT * FROM " + name + " ORDER BY rowid")
			if err != nil {
				t.Fatal(err)
			}
			defer rrows.Close()
			var gotRows []map[string]any
			for rrows.Next() {
				holders := make([]any, len(colNames))
				ptrs := make([]any, len(colNames))
				for i := range holders {
					ptrs[i] = &holders[i]
				}
				if err := rrows.Scan(ptrs...); err != nil {
					t.Fatal(err)
				}
				row := map[string]any{}
				for i, c := range colNames {
					row[c] = normalizeDBValue(holders[i])
				}
				gotRows = append(gotRows, row)
			}
			if err := rrows.Err(); err != nil {
				t.Fatal(err)
			}
			wantRows := make([]map[string]any, len(want.Rows))
			for i, wr := range want.Rows {
				norm := map[string]any{}
				for k, v := range wr {
					norm[k] = normalizeDBValue(v)
				}
				wantRows[i] = norm
			}
			if !reflect.DeepEqual(gotRows, wantRows) {
				t.Fatalf("rows differ:\ngot  %v\nwant %v", gotRows, wantRows)
			}
		})
	}

	if after := fileMD5(t, dbPath); after != before {
		t.Fatalf("read-only open mutated the file: %s -> %s", before, after)
	}
}

// normalizeDBValue maps both sides to one comparable shape: integers
// as int64 (JSON numbers decode as float64), text as string, NULL nil.
func normalizeDBValue(v any) any {
	switch x := v.(type) {
	case float64:
		return int64(x)
	case int64:
		return x
	case string:
		return x
	case nil:
		return nil
	default:
		return x
	}
}
