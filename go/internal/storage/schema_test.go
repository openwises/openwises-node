package storage

import (
	"crypto/md5"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// The admission equivalence gate of migration slice 4: the ACKed DDL
// V2 text (fixtures/admission, extracted verbatim from Codex's letter,
// md5-pinned in provenance.json) must describe ONE logical schema per
// role in both dialects, and the Go logical model must regenerate a
// structurally identical schema.

func admissionFixture(t *testing.T, name string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "fixtures", "admission", name))
	if err != nil {
		t.Fatalf("read fixture %s: %v", name, err)
	}
	return string(raw)
}

type parsedBlocks struct {
	centerPG, centerSQLite, instancePG, instanceSQLite             *Schema
	rawCenterPG, rawCenterSQLite, rawInstancePG, rawInstanceSQLite string
}

func parseAll(t *testing.T) parsedBlocks {
	t.Helper()
	b := parsedBlocks{
		rawCenterPG:       admissionFixture(t, "ddl_v2_center_postgresql.sql"),
		rawCenterSQLite:   admissionFixture(t, "ddl_v2_center_sqlite.sql"),
		rawInstancePG:     admissionFixture(t, "ddl_v2_instance_postgresql.sql"),
		rawInstanceSQLite: admissionFixture(t, "ddl_v2_instance_sqlite.sql"),
	}
	var err error
	if b.centerPG, err = ParseDDL(b.rawCenterPG); err != nil {
		t.Fatalf("parse center pg: %v", err)
	}
	if b.centerSQLite, err = ParseDDL(b.rawCenterSQLite); err != nil {
		t.Fatalf("parse center sqlite: %v", err)
	}
	if b.instancePG, err = ParseDDL(b.rawInstancePG); err != nil {
		t.Fatalf("parse instance pg: %v", err)
	}
	if b.instanceSQLite, err = ParseDDL(b.rawInstanceSQLite); err != nil {
		t.Fatalf("parse instance sqlite: %v", err)
	}
	return b
}

func TestAdmissionFixtureProvenance(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "fixtures", "admission", "provenance.json"))
	if err != nil {
		t.Fatal(err)
	}
	var prov struct {
		SourceLetter string `json:"source_letter"`
		SourceMD5    string `json:"source_md5"`
		Files        map[string]struct {
			MD5   string `json:"md5"`
			Bytes int    `json:"bytes"`
		} `json:"files"`
	}
	if err := json.Unmarshal(raw, &prov); err != nil {
		t.Fatal(err)
	}
	// The ACKed V2 letter, md5 verified against the handover box copy.
	if prov.SourceMD5 != "5a22ddf7fdab96cb91b107a42b02715c" {
		t.Fatalf("letter md5 drifted: %s", prov.SourceMD5)
	}
	for name, want := range prov.Files {
		body := admissionFixture(t, name)
		sum := md5.Sum([]byte(body))
		if hex.EncodeToString(sum[:]) != want.MD5 || len(body) != want.Bytes {
			t.Fatalf("fixture %s drifted from provenance", name)
		}
	}
}

func TestAdmissionCrossDialectEquivalence(t *testing.T) {
	b := parseAll(t)
	t.Run("center pg equals sqlite", func(t *testing.T) {
		if !reflect.DeepEqual(b.centerPG, b.centerSQLite) {
			t.Fatalf("center schemas differ:\npg: %+v\nsqlite: %+v", b.centerPG, b.centerSQLite)
		}
	})
	t.Run("instance pg equals sqlite", func(t *testing.T) {
		if !reflect.DeepEqual(b.instancePG, b.instanceSQLite) {
			t.Fatalf("instance schemas differ:\npg: %+v\nsqlite: %+v", b.instancePG, b.instanceSQLite)
		}
	})
}

func TestAdmissionPinnedCounts(t *testing.T) {
	b := parseAll(t)
	// Column/constraint counts pinned by the final-DDL review of the
	// ACKed text (center admissions 23/33, events 11/15, local 20/30).
	cases := []struct {
		schema             *Schema
		table              string
		wantCols, wantCons int
	}{
		{b.centerPG, "operator_admissions", 23, 33},
		{b.centerSQLite, "operator_admissions", 23, 33},
		{b.centerPG, "operator_admission_events", 11, 15},
		{b.centerSQLite, "operator_admission_events", 11, 15},
		{b.instancePG, "operator_local_admissions", 20, 30},
		{b.instanceSQLite, "operator_local_admissions", 20, 30},
		{b.instancePG, "operator_admission_events", 11, 15},
		{b.instanceSQLite, "operator_admission_events", 11, 15},
	}
	for _, c := range cases {
		tbl := c.schema.Table(c.table)
		if tbl == nil {
			t.Fatalf("table %s missing", c.table)
		}
		if len(tbl.Columns) != c.wantCols || len(tbl.Constraints) != c.wantCons {
			t.Fatalf("%s: got %d cols / %d constraints, want %d / %d",
				c.table, len(tbl.Columns), len(tbl.Constraints), c.wantCols, c.wantCons)
		}
	}
}

func structural(s *Schema) *Schema {
	out := &Schema{Indexes: s.Indexes}
	for _, tbl := range s.Tables {
		nt := Table{Name: tbl.Name, Columns: tbl.Columns}
		for _, c := range tbl.Constraints {
			if c.Kind != "check" {
				nt.Constraints = append(nt.Constraints, c)
			}
		}
		out.Tables = append(out.Tables, nt)
	}
	return out
}

func TestAdmissionGenerationRoundTrip(t *testing.T) {
	b := parseAll(t)
	for _, tc := range []struct {
		name   string
		schema *Schema
	}{
		{"center", b.centerPG},
		{"instance", b.instancePG},
	} {
		for _, d := range []Dialect{DialectSQLite, DialectPostgres} {
			t.Run(tc.name+"/"+string(d), func(t *testing.T) {
				gen := GenerateDDL(tc.schema, d)
				back, err := ParseDDL(gen)
				if err != nil {
					t.Fatalf("reparse generated %s DDL: %v", d, err)
				}
				if !reflect.DeepEqual(structural(tc.schema), structural(back)) {
					t.Fatalf("generated %s DDL drifted:\nwant %+v\ngot %+v", d, structural(tc.schema), structural(back))
				}
			})
		}
	}
}

func TestAdmissionCrossRoleEvents(t *testing.T) {
	b := parseAll(t)
	center := b.centerPG.Table("operator_admission_events")
	local := b.instancePG.Table("operator_admission_events")
	if center == nil || local == nil {
		t.Fatal("events table missing in a role")
	}
	if !reflect.DeepEqual(center.Columns, local.Columns) {
		t.Fatal("events columns differ across roles")
	}
	// Same constraint names/kinds; only the FK target is role-local.
	sig := func(tbl *Table) map[string]string {
		out := map[string]string{}
		for _, c := range tbl.Constraints {
			out[c.Name] = c.Kind
		}
		return out
	}
	if !reflect.DeepEqual(sig(center), sig(local)) {
		t.Fatal("events constraint signature differs across roles")
	}
	fkCenter := center.Constraint("operator_admission_events_reservation_order_fk")
	fkLocal := local.Constraint("operator_admission_events_reservation_order_fk")
	if fkCenter == nil || fkLocal == nil {
		t.Fatal("events fk constraint missing")
	}
	if fkCenter.RefTable != "operator_admissions" || fkLocal.RefTable != "operator_local_admissions" {
		t.Fatalf("events fk targets: center %s, local %s", fkCenter.RefTable, fkLocal.RefTable)
	}
	ixCenter := b.centerPG.Index("operator_admission_events_version_unique")
	ixLocal := b.instancePG.Index("operator_admission_events_version_unique")
	if !reflect.DeepEqual(ixCenter, ixLocal) {
		t.Fatal("events version index differs across roles")
	}
}

func TestAdmissionSlotKeysMatchScopeContract(t *testing.T) {
	b := parseAll(t)
	var scope struct {
		TimeContract struct {
			Unit                string `json:"unit"`
			MillisecondsAllowed bool   `json:"milliseconds_allowed"`
		} `json:"time_contract"`
		LocalSlotContract struct {
			CentralSlotKey  []string `json:"central_slot_key"`
			InstanceSlotKey []string `json:"instance_slot_key"`
		} `json:"local_slot_contract"`
	}
	if err := json.Unmarshal([]byte(admissionFixture(t, "scope_clock_and_local_mapping.json")), &scope); err != nil {
		t.Fatal(err)
	}
	// B1: epoch seconds, milliseconds not allowed.
	if scope.TimeContract.Unit != "unix_epoch_seconds" || scope.TimeContract.MillisecondsAllowed {
		t.Fatalf("time contract drifted: %+v", scope.TimeContract)
	}
	centerSlot := b.centerPG.Index("operator_admissions_active_slot")
	localSlot := b.instancePG.Index("operator_local_admissions_active_slot")
	if centerSlot == nil || localSlot == nil {
		t.Fatal("active slot index missing")
	}
	if !reflect.DeepEqual(centerSlot.Columns, scope.LocalSlotContract.CentralSlotKey) {
		t.Fatalf("center slot %v != contract %v", centerSlot.Columns, scope.LocalSlotContract.CentralSlotKey)
	}
	if !reflect.DeepEqual(localSlot.Columns, scope.LocalSlotContract.InstanceSlotKey) {
		t.Fatalf("instance slot %v != contract %v", localSlot.Columns, scope.LocalSlotContract.InstanceSlotKey)
	}
	// The slot predicate covers exactly the active state set.
	for _, ix := range []*Index{centerSlot, localSlot} {
		for _, s := range ActiveStates {
			if !strings.Contains(ix.Where, "'"+s+"'") {
				t.Fatalf("slot predicate misses active state %s: %s", s, ix.Where)
			}
		}
		for _, s := range TerminalStates {
			if strings.Contains(ix.Where, "'"+s+"'") {
				t.Fatalf("slot predicate includes terminal state %s: %s", s, ix.Where)
			}
		}
	}
}

var stateListRe = regexp.MustCompile(`state IN \(([^)]*)\)`)

func TestAdmissionStateSetMatchesCode(t *testing.T) {
	b := parseAll(t)
	want := append(append([]string{}, ActiveStates...), TerminalStates...)
	sort.Strings(want)
	for _, raw := range []string{b.rawCenterPG, b.rawInstancePG} {
		m := stateListRe.FindStringSubmatch(raw)
		if m == nil {
			t.Fatal("state IN list not found")
		}
		var got []string
		for _, part := range strings.Split(m[1], ",") {
			got = append(got, strings.Trim(strings.TrimSpace(part), "'"))
		}
		sort.Strings(got)
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("DDL state set %v != code state set %v", got, want)
		}
	}
}

func TestAdmissionTypePins(t *testing.T) {
	b := parseAll(t)
	// B1/type contract: identifiers TEXT; created/updated/version and
	// the 0/1 provider_seen flag INTEGER epoch/int64 class.
	for _, s := range []*Schema{b.centerPG, b.instancePG} {
		for _, tbl := range s.Tables {
			for _, col := range tbl.Columns {
				switch col.Name {
				case "created", "updated", "version", "provider_seen",
					"binding_revision", "prior_version", "new_version":
					if col.Type != TypeInt {
						t.Fatalf("%s.%s type %s, want int", tbl.Name, col.Name, col.Type)
					}
				default:
					if col.Type != TypeText {
						t.Fatalf("%s.%s type %s, want text", tbl.Name, col.Name, col.Type)
					}
				}
			}
		}
	}
	// Physical rendering: PG renders int as BIGINT, SQLite as INTEGER.
	if !strings.Contains(GenerateDDL(b.centerPG, DialectPostgres), "version BIGINT") {
		t.Fatal("pg generation does not render BIGINT")
	}
	if !strings.Contains(GenerateDDL(b.centerPG, DialectSQLite), "version INTEGER") {
		t.Fatal("sqlite generation does not render INTEGER")
	}
}
