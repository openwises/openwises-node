package connectivity

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"openwises/platform/internal/storage"
)

// registryTrace drives one onboarding saga and records every outcome
// with the random hostname normalized, so two backends can be compared
// step for step.
func registryTrace(t *testing.T, reg *Registry, rig *f3vRig) []string {
	t.Helper()
	var trace []string
	host := ""
	norm := func(v any) string {
		s := fmt.Sprintf("%v", v)
		if host != "" {
			s = strings.ReplaceAll(s, host, "<host>")
		}
		return s
	}
	rec := func(step string, out any, verdict Verdict, err error) {
		trace = append(trace, fmt.Sprintf("%s|%s|%v|%s", step, norm(out), verdict, f3vErrStr(err)))
	}
	if err := reg.Initialize(); err != nil {
		t.Fatal(err)
	}
	if err := reg.Initialize(); err != nil { // idempotent
		t.Fatal(err)
	}
	out, v, err := reg.EnrollClassified("inst-1", "owner-1", []string{"8.8.8.8"}, nil, nil, true)
	if row, _ := reg.getRow("inst-1"); row != nil {
		host = row["hostname"].(string)
	}
	rec("enroll", out, v, err)
	out, v, err = reg.EnrollClassified("inst-1", "owner-1", []string{"8.8.8.8"}, nil, nil, true)
	rec("enroll-same", out, v, err)
	out, v, err = reg.EnrollClassified("inst-1", "owner-1", []string{"1.1.1.1"}, nil, nil, true)
	rec("enroll-changed", out, v, err)
	state, v, err := reg.ReconcileClassified("inst-1", "owner-1", rig.ports())
	rec("reconcile", state, v, err)
	// drive the published branch directly (provider fakes stop at
	// awaiting_connector) so the touch/public-entry writes run too
	rec("publish", nil, VerdictUnclassified, reg.updatePublished("inst-1", rig.clock))
	rig.clock += 30
	touched, err := reg.TouchPublication("inst-1", "owner-1")
	rec("touch", touched, VerdictUnclassified, err)
	entry, err := reg.PublicEntry("inst-1")
	rec("public", entry, VerdictUnclassified, err)
	err = reg.Suspend("inst-1", "owner-1")
	rec("suspend", nil, VerdictUnclassified, err)
	row, err := reg.getRow("inst-1")
	rec("row", row, VerdictUnclassified, err)
	missing, err := reg.getRow("inst-none")
	rec("missing", missing, VerdictUnclassified, err)
	_, v, err = reg.EnrollClassified("inst-1", "owner-2", []string{"8.8.8.8"}, nil, nil, true)
	rec("enroll-wrong-owner", nil, v, err)
	return trace
}

func newRig(clock int64) *f3vRig {
	return &f3vRig{auth: &f3vAuthority{snaps: []*AuthoritySnapshot{f3vSnap()}}, clock: clock,
		pub: &f3vPub{}, tun: &f3vTunnel{}}
}

// TestRegistryPostgresParityLive runs the same saga on registry.db and
// on PostgreSQL and requires identical traces.
func TestRegistryPostgresParityLive(t *testing.T) {
	dsn := os.Getenv("OPENWISES_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("integration: set OPENWISES_TEST_PG_DSN to a dedicated test PostgreSQL")
	}
	sqliteRig := newRig(1700000000)
	sreg, err := NewRegistry(filepath.Join(t.TempDir(), "registry.db"), "example.invalid", sqliteRig.auth,
		func() int64 { return sqliteRig.clock }, true, "tunnel", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer sreg.Close()
	want := registryTrace(t, sreg, sqliteRig)

	ctx := context.Background()
	schema := fmt.Sprintf("t_reg_%d", time.Now().UnixNano())
	admin, err := storage.OpenPostgresSQL(ctx, dsn, "")
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	if _, err := admin.Exec(`CREATE SCHEMA ` + schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { admin.Exec(`DROP SCHEMA IF EXISTS ` + schema + ` CASCADE`) })
	db, err := storage.OpenPostgresSQL(ctx, dsn, schema)
	if err != nil {
		t.Fatal(err)
	}
	pgRig := newRig(1700000000)
	preg, err := NewRegistryPostgres(db, "example.invalid", pgRig.auth,
		func() int64 { return pgRig.clock }, true, "tunnel", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer preg.Close()
	if preg.Dialect() != storage.DialectPostgres {
		t.Fatal("dialect not postgres")
	}
	got := registryTrace(t, preg, pgRig)
	if len(got) != len(want) {
		t.Fatalf("trace length %d vs %d", len(got), len(want))
	}
	for i := range want {
		t.Logf("step %d: %s", i, want[i])
		if got[i] != want[i] {
			t.Errorf("step %d differs:\n sqlite:   %s\n postgres: %s", i, want[i], got[i])
		}
	}
	var n int
	if err := db.QueryRow(`SELECT count(*) FROM onboarding`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("PG onboarding rows = %d, %v (search_path must pin the registry schema)", n, err)
	}
}

func TestNewRegistryPostgresValidates(t *testing.T) {
	if _, err := NewRegistryPostgres(nil, "example.invalid", nil, nil, true, "tunnel", nil, nil); err == nil {
		t.Fatal("nil handle accepted")
	}
	if _, err := NewRegistryPostgres(&sql.DB{}, "bad zone", nil, nil, true, "tunnel", nil, nil); err == nil {
		t.Fatal("bad zone accepted")
	}
	if _, err := NewRegistryPostgres(&sql.DB{}, "example.invalid", nil, nil, true, "sideways", nil, nil); err == nil {
		t.Fatal("bad route accepted")
	}
}
