package nodeconfig

import (
	"encoding/json"
	"strings"
	"testing"
)

func wsBody(t *testing.T, ws string) map[string]any {
	t.Helper()
	var m map[string]any
	dec := json.NewDecoder(strings.NewReader(`{"schema_version":1,"instance_id":"inst-a","applied_rev":0,"workspaces":` + ws + `}`))
	dec.UseNumber()
	if err := dec.Decode(&m); err != nil {
		t.Fatal(err)
	}
	return m
}

const wsSeat = `{"seat_ref":"sco_0123456789abcdef0123456789abcdef","ssh":{"host":"ssh.node.example","port":22,"username":"u_mk_0123456789ab"},` +
	`"public_key_fingerprint":"SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU","workspace":"/home/u_mk_0123456789ab/workspace","missing":[]}`

func TestParseWorkspaces(t *testing.T) {
	ok := `{"host_keys":[{"type":"ssh-ed25519","sha256":"SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU"}],"seats":[` + wsSeat + `]}`
	r, err := Parse(wsBody(t, ok))
	if err != nil || r.Workspaces == nil || len(r.Workspaces.Seats) != 1 || r.Workspaces.Seats[0].Port != 22 || len(r.Workspaces.HostKeys) != 1 {
		t.Fatalf("valid: %v %v", r, err)
	}
	// With usage as well.
	var m map[string]any
	_ = json.Unmarshal([]byte(`{"schema_version":1,"instance_id":"inst-a","applied_rev":0,"usage":[],"workspaces":{"host_keys":[],"seats":[]}}`), &m)
	if _, err := Parse(m); err != nil {
		t.Fatalf("usage + workspaces: %v", err)
	}
	for _, bad := range []string{
		`{"seats":[]}`,
		`{"host_keys":[],"seats":[],"x":1}`,
		`{"host_keys":[{"type":"ssh-dss","sha256":"SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU"}],"seats":[]}`,
		`{"host_keys":[{"type":"ssh-ed25519","sha256":"MD5:aa"}],"seats":[]}`,
		`{"host_keys":[],"seats":[` + strings.Replace(wsSeat, `"port":22`, `"port":70000`, 1) + `]}`,
		`{"host_keys":[],"seats":[` + strings.Replace(wsSeat, `u_mk_0123456789ab"}`, `root;rm"}`, 1) + `]}`,
		`{"host_keys":[],"seats":[` + strings.Replace(wsSeat, `ssh.node.example`, `evil host`, 1) + `]}`,
		`{"host_keys":[],"seats":[` + strings.Replace(wsSeat, `"missing":[]`, `"missing":["whatever"]`, 1) + `]}`,
		`{"host_keys":[],"seats":[` + strings.Replace(wsSeat, `/home/u_mk_0123456789ab/workspace`, `/home/../etc`, 1) + `]}`,
		`{"host_keys":[],"seats":[` + strings.Replace(wsSeat, `sco_0123456789abcdef0123456789abcdef`, `sco_x`, 1) + `]}`,
		`{"host_keys":[],"seats":[` + strings.Replace(wsSeat, `,"missing":[]`, ``, 1) + `]}`,
		`{"host_keys":[],"seats":[` + wsSeat + `,` + wsSeat + `]}`,
	} {
		// Dropped, while the exchange itself still parses.
		if r, err := Parse(wsBody(t, bad)); err != nil || r.Workspaces != nil {
			t.Fatalf("accepted %s: %v", bad, err)
		}
	}
}
