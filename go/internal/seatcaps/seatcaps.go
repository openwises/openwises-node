// Package seatcaps is the node's seat permission model (node 1.0.40,
// docs/seat-capabilities.md): one registry of capabilities, a default and a
// grantable flag per role, and the resolver that turns a role plus optional
// plan/seat overrides into the effective permissions. The root seat guard
// (deploy/node/seat/openwises-seat-guard) enforces them; its self-check
// verifies them (finding codes start with each capability's check name).
//
// Kris 11-29: 「能不给就不给」. An override can always take a capability
// away; it can grant one only where the role's grantable flag allows, so
// net.lan, host.processes, host.info, fs.node and ports.node never reach a
// seat whatever a plan says.
package seatcaps

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"sync"
)

// Roles.
const (
	RoleOwner = "owner" // the node owner's own account: everything
	RoleSeat  = "seat"  // a sold or assigned seat
	RoleGift  = "gift"  // a gift seat (赠送席位): same as seat
	RoleGate  = "gate"  // a test/gate seat: same as seat, flagged for checks
)

// Capability statuses.
const (
	StatusEnforced = "enforced"
	StatusPlanned  = "planned" // registered, enforcement in a later release
)

// Capability is one registry entry.
type Capability struct {
	ID        string            `json:"id"`
	Title     map[string]string `json:"title"`
	Default   map[string]bool   `json:"default"`
	Grantable map[string]bool   `json:"grantable"`
	Enforce   []string          `json:"enforce"`
	Guard     string            `json:"guard"`
	Check     string            `json:"check"`
	Status    string            `json:"status"`
}

// Registry is the whole table.
type Registry struct {
	SchemaVersion int          `json:"schema_version"`
	Roles         []string     `json:"roles"`
	Capabilities  []Capability `json:"capabilities"`
}

//go:embed registry.json
var registryJSON []byte

var (
	once sync.Once
	reg  Registry
	rerr error
)

// Load returns the embedded registry (parsed once).
func Load() (Registry, error) {
	once.Do(func() { reg, rerr = Parse(registryJSON) })
	return reg, rerr
}

// Parse decodes a registry strictly (unknown keys refused).
func Parse(b []byte) (Registry, error) {
	var r Registry
	d := json.NewDecoder(bytesReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(&r); err != nil {
		return Registry{}, err
	}
	return r, nil
}

var (
	idRe    = regexp.MustCompile(`^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)?$`)
	nameRe  = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)
	allRole = []string{RoleOwner, RoleSeat, RoleGift, RoleGate}
)

// Validate checks the registry schema: version, the four roles, unique
// well-formed ids, a title in every language, a default and a grantable
// flag per role (titles: every visible language at least), a default never above what is grantable, enforcement
// named, and an enforced capability with a guard function and a check.
func (r Registry) Validate(languages []string) error {
	if r.SchemaVersion != 1 {
		return fmt.Errorf("schema_version %d", r.SchemaVersion)
	}
	if fmt.Sprint(r.Roles) != fmt.Sprint(allRole) {
		return fmt.Errorf("roles %v, want %v", r.Roles, allRole)
	}
	if len(r.Capabilities) == 0 {
		return fmt.Errorf("no capabilities")
	}
	seen := map[string]bool{}
	for _, c := range r.Capabilities {
		if !idRe.MatchString(c.ID) || seen[c.ID] {
			return fmt.Errorf("capability id %q bad or duplicated", c.ID)
		}
		seen[c.ID] = true
		for _, l := range languages {
			if c.Title[l] == "" {
				return fmt.Errorf("%s: no %s title", c.ID, l)
			}
		}
		for _, role := range allRole {
			d, ok1 := c.Default[role]
			g, ok2 := c.Grantable[role]
			if !ok1 || !ok2 {
				return fmt.Errorf("%s: role %s needs default and grantable", c.ID, role)
			}
			if d && !g {
				return fmt.Errorf("%s: role %s on by default but not grantable", c.ID, role)
			}
		}
		if len(c.Default) != len(allRole) || len(c.Grantable) != len(allRole) {
			return fmt.Errorf("%s: unknown role", c.ID)
		}
		if !c.Default[RoleOwner] {
			return fmt.Errorf("%s: the owner has every capability", c.ID)
		}
		if len(c.Enforce) == 0 {
			return fmt.Errorf("%s: no enforcement named", c.ID)
		}
		switch c.Status {
		case StatusEnforced:
			if !nameRe.MatchString(c.Guard) || !nameRe.MatchString(c.Check) {
				return fmt.Errorf("%s: enforced needs guard function and check name", c.ID)
			}
		case StatusPlanned:
			if c.Guard != "" && !nameRe.MatchString(c.Guard) || c.Check != "" && !nameRe.MatchString(c.Check) {
				return fmt.Errorf("%s: bad guard/check name", c.ID)
			}
		default:
			return fmt.Errorf("%s: status %q", c.ID, c.Status)
		}
	}
	return nil
}

// Find returns the capability with that id.
func (r Registry) Find(id string) (Capability, bool) {
	for _, c := range r.Capabilities {
		if c.ID == id {
			return c, true
		}
	}
	return Capability{}, false
}

// KnownRole reports whether role is one of the four.
func KnownRole(role string) bool {
	for _, x := range allRole {
		if x == role {
			return true
		}
	}
	return false
}

// Effective resolves role defaults plus overrides (applied in order: plan,
// then seat). An unknown role resolves as a seat (fail closed); unknown
// capability ids in an override are ignored; an override grants only what
// the role may be granted and can always take a capability away.
func (r Registry) Effective(role string, overrides ...map[string]bool) map[string]bool {
	if !KnownRole(role) {
		role = RoleSeat
	}
	out := map[string]bool{}
	for _, c := range r.Capabilities {
		v := c.Default[role]
		for _, o := range overrides {
			if x, ok := o[c.ID]; ok {
				v = x && c.Grantable[role]
			}
		}
		out[c.ID] = v
	}
	return out
}

// View is one capability as a read-only API shows it.
type View struct {
	ID      string `json:"id"`
	Title   string `json:"title"`
	Allowed bool   `json:"allowed"`
	Status  string `json:"status"`
}

// Views lists the effective permissions in registry order, titles in lang
// (English when the language has none).
func (r Registry) Views(role, lang string, overrides ...map[string]bool) []View {
	eff := r.Effective(role, overrides...)
	out := make([]View, 0, len(r.Capabilities))
	for _, c := range r.Capabilities {
		t := c.Title[lang]
		if t == "" {
			t = c.Title["en"]
		}
		out = append(out, View{ID: c.ID, Title: t, Allowed: eff[c.ID], Status: c.Status})
	}
	return out
}

// Never lists the capabilities a role can never be granted (sorted).
func (r Registry) Never(role string) []string {
	var out []string
	for _, c := range r.Capabilities {
		if !c.Grantable[role] {
			out = append(out, c.ID)
		}
	}
	sort.Strings(out)
	return out
}

func bytesReader(b []byte) *bytes.Reader { return bytes.NewReader(b) }
