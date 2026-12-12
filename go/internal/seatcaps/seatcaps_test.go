package seatcaps

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"openwises/platform/internal/i18n"
)

func repoFile(t *testing.T, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "..", rel))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func mustLoad(t *testing.T) Registry {
	t.Helper()
	r, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// The registry is valid against the shared language set (languages.json).
func TestRegistryValid(t *testing.T) {
	if err := mustLoad(t).Validate(i18n.Codes()); err != nil {
		t.Fatal(err)
	}
}

// Kris 11-29: these never reach any seat role, whatever an override says.
func TestNeverGrantableToSeats(t *testing.T) {
	r := mustLoad(t)
	never := []string{"host.info", "host.processes", "net.lan", "net.lan_view", "fs.node", "ports.node"}
	all := map[string]bool{}
	for _, c := range r.Capabilities {
		all[c.ID] = true
	}
	for _, role := range []string{RoleSeat, RoleGift, RoleGate, "", "bogus"} {
		eff := r.Effective(role, all, all)
		for _, id := range never {
			if eff[id] {
				t.Fatalf("role %q: %s granted by override", role, id)
			}
		}
	}
	for _, role := range []string{RoleSeat, RoleGift, RoleGate} {
		got := strings.Join(r.Never(role), " ")
		for _, id := range never {
			if !strings.Contains(" "+got+" ", " "+id+" ") {
				t.Fatalf("role %s: %s must be not grantable (have %s)", role, id, got)
			}
		}
	}
}

func TestEffective(t *testing.T) {
	r := mustLoad(t)
	seat := r.Effective(RoleSeat)
	want := map[string]bool{"host.info": false, "host.processes": false, "net.lan": false, "net.egress": true,
		"fs.workspace": true, "ports.listen": true, "docker": false, "res.unlimited_memory": false}
	for id, v := range want {
		if seat[id] != v {
			t.Fatalf("seat %s = %v, want %v", id, seat[id], v)
		}
	}
	for id, v := range r.Effective(RoleOwner) {
		if !v {
			t.Fatalf("owner lacks %s", id)
		}
	}
	// gift and gate seats are seats
	for _, role := range []string{RoleGift, RoleGate} {
		for id, v := range r.Effective(role) {
			if v != seat[id] {
				t.Fatalf("%s differs from seat on %s", role, id)
			}
		}
	}
	// plan grants docker, the seat override takes it back; egress can be taken away
	eff := r.Effective(RoleSeat, map[string]bool{"docker": true}, map[string]bool{"docker": false, "net.egress": false})
	if eff["docker"] || eff["net.egress"] {
		t.Fatalf("override: %v", eff)
	}
	if eff := r.Effective(RoleSeat, map[string]bool{"docker": true, "nope": true}); !eff["docker"] || len(eff) != len(r.Capabilities) {
		t.Fatalf("grantable override: %v", eff)
	}
	v := r.Views(RoleSeat, "zh")
	if len(v) != len(r.Capabilities) || v[0].ID != "host.info" || v[0].Allowed || v[0].Title == "" {
		t.Fatalf("views: %+v", v[0])
	}
}

// Every enforced capability has its enforcement function in the seat guard
// and its probe in the seat check (scripts/seat_view_check.sh), and the doc
// names it: a new capability = registry entry + guard function + check + test.
func TestEnforcementAndChecksExist(t *testing.T) {
	r := mustLoad(t)
	guard := repoFile(t, "deploy/node/seat/openwises-seat-guard")
	check := repoFile(t, "scripts/seat_view_check.sh")
	doc := repoFile(t, "docs/seat-capabilities.md")
	for _, c := range r.Capabilities {
		if c.Guard != "" && !regexp.MustCompile(`(?m)^`+regexp.QuoteMeta(c.Guard)+`\(\) \{`).MatchString(guard) {
			t.Errorf("%s: guard function %s() missing", c.ID, c.Guard)
		}
		if c.Check != "" && !strings.Contains(check, " "+c.Check+" ") {
			t.Errorf("%s: check %s missing in seat_view_check.sh", c.ID, c.Check)
		}
		if !strings.Contains(doc, c.ID) {
			t.Errorf("%s: not in docs/seat-capabilities.md", c.ID)
		}
	}
}

func TestParseStrict(t *testing.T) {
	if _, err := Parse([]byte(`{"schema_version":1,"roles":[],"capabilities":[],"extra":1}`)); err == nil {
		t.Fatal("unknown key accepted")
	}
	bad := Registry{SchemaVersion: 1, Roles: allRole, Capabilities: []Capability{{ID: "x.y", Title: map[string]string{"en": "X"},
		Default:   map[string]bool{"owner": true, "seat": true, "gift": false, "gate": false},
		Grantable: map[string]bool{"owner": true, "seat": false, "gift": false, "gate": false},
		Enforce:   []string{"m"}, Guard: "g", Check: "c", Status: StatusEnforced}}}
	if err := bad.Validate([]string{"en"}); err == nil || !strings.Contains(err.Error(), "not grantable") {
		t.Fatalf("default above grantable: %v", err)
	}
}
