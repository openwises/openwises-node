package instanceweb

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"

	"openwises/platform/internal/legacybrand"
)

// Golden replay of enforce.check_all (testdata/golden_enforce.json from
// go/fixtures/generate_instanceweb_enforce_golden.py): the real Python pass
// on the "usr" world with recorded fakes; Go's CheckAll must produce the
// same log lines, the same side calls in order and the same rows.
func TestEnforceCheckAllGolden(t *testing.T) {
	g := loadGoldenFile(t, "golden_enforce.json")
	raw, err := legacybrand.ReadFixture(filepath.Join("testdata", "golden_enforce.json"))
	if err != nil {
		t.Fatal(err)
	}
	var extra struct {
		Scenarios []struct {
			Name           string           `json:"name"`
			World          string           `json:"world"`
			SQL            string           `json:"req_sql"`
			Usr            usrScript        `json:"usr"`
			Logs           []string         `json:"logs"`
			SideCalls      []map[string]any `json:"side_calls"`
			DBAfter        [][][]any        `json:"db_after"`
			DBAfterQueries []string         `json:"db_after_queries"`
		} `json:"scenarios"`
	}
	if err := json.Unmarshal(raw, &extra); err != nil {
		t.Fatal(err)
	}
	if len(extra.Scenarios) < 20 {
		t.Fatalf("only %d scenarios", len(extra.Scenarios))
	}
	for _, sc := range extra.Scenarios {
		sc := sc
		t.Run(sc.Name, func(t *testing.T) {
			a, _ := goldenApp(t, g, sc.World)
			if _, err := a.Store.DB.Exec(sc.SQL); err != nil {
				t.Fatal(err)
			}
			f := &usrFake{s: sc.Usr, counts: map[string]int{}}
			UsrSetGateway(a, f)
			UsrSetHostOps(a, f)
			UsrSetHookRunner(a, f.runHook)
			a.Mail = f
			t.Cleanup(func() { UsrForget(a) })
			var logs []string
			if err := a.CheckAll(context.Background(), func(m string) { logs = append(logs, m) }, true); err != nil {
				logs = append(logs, "check failed: "+err.Error())
			}
			gl, _ := json.Marshal(logs)
			wl, _ := json.Marshal(sc.Logs)
			if len(logs) == 0 {
				gl = []byte("[]")
			}
			if len(sc.Logs) == 0 {
				wl = []byte("[]")
			}
			if string(gl) != string(wl) {
				t.Errorf("logs\n got %s\nwant %s", gl, wl)
			}
			got, _ := json.Marshal(f.calls)
			want, _ := json.Marshal(sc.SideCalls)
			if len(f.calls) == 0 {
				got = []byte("[]")
			}
			if len(sc.SideCalls) == 0 {
				want = []byte("[]")
			}
			if !jsonEquivalent(got, want) {
				t.Errorf("side calls\n got %s\nwant %s", got, want)
			}
			for i, q := range sc.DBAfterQueries {
				rows, err := a.Store.DB.Query(q)
				if err != nil {
					t.Fatal(err)
				}
				gotRows := [][]any{}
				cols, _ := rows.Columns()
				for rows.Next() {
					vals := make([]any, len(cols))
					ptrs := make([]any, len(cols))
					for j := range vals {
						ptrs[j] = &vals[j]
					}
					rows.Scan(ptrs...)
					for j, v := range vals {
						if b, ok := v.([]byte); ok {
							vals[j] = string(b)
						}
					}
					gotRows = append(gotRows, vals)
				}
				rows.Close()
				gj, _ := json.Marshal(gotRows)
				wj, _ := json.Marshal(sc.DBAfter[i])
				if !jsonEquivalent(gj, wj) {
					t.Errorf("db_after %q\n got %s\nwant %s", q, gj, wj)
				}
			}
		})
	}
}
