//go:build crossline

// Cross-line assembly test (centre hub + node agent in one process); builds
// only with -tags crossline on a tree where both lines share one copy of the
// shared packages. See docs/agent-handoff.md (main integration).

package licensing_test

// #26 F1 S2 assembly-level TokenPath (R1.4): a real httptest server over
// the real hubroutes Runtime handler and the real InstanceService on
// synthetic SQLite, with a real enrolled grant and valid DPoP proofs.
// The 4-field request must reach the op logic (asserted on the op row);
// the 3-field request keeps the legacy behaviour including replay
// revocation.

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"

	"openwises/platform/internal/hubroutes"
	"openwises/platform/internal/nodeidentity"
	"openwises/platform/internal/nodelicensing"
)

func TestF1S2AssemblyTokenPathRealGrant(t *testing.T) {
	env := licensing.NewF1AssemblyEnv(t)
	rt := &hubroutes.Runtime{
		Fallback: http.NotFoundHandler(), Enabled: true, Service: env.Service,
		Peer:        func(r *http.Request) (string, error) { return "203.0.113.7", nil },
		OwnerHandle: func(r *http.Request) string { return "" },
	}
	srv := httptest.NewServer(rt)
	defer srv.Close()
	post := func(body map[string]any) (int, map[string]any) {
		t.Helper()
		raw, _ := json.Marshal(body)
		req, err := http.NewRequest(http.MethodPost, srv.URL+licensing.TokenPath, strings.NewReader(string(raw)))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("DPoP", env.Proof(t, licensing.TokenPath))
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		data, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		var out map[string]any
		if err := json.Unmarshal(data, &out); err != nil {
			t.Fatalf("body %q: %v", data, err)
		}
		return resp.StatusCode, out
	}
	keys := func(m map[string]any) string {
		var ks []string
		for k := range m {
			ks = append(ks, k)
		}
		sort.Strings(ks)
		return strings.Join(ks, ",")
	}
	const grantKeys = "access_token,expires_at,refresh_token,scope,site,site_id,subject,token_type"
	id := strings.Repeat("Q", 42) + "_"
	body := func(refresh string, withID bool) map[string]any {
		m := map[string]any{"grant_type": "refresh_token", "refresh_token": refresh, "client_id": identity.InstanceClientID}
		if withID {
			m["rotation_id"] = id
		}
		return m
	}
	opRows := func() int64 {
		return env.Count(t, "SELECT count(*) FROM instance_rotation_ops WHERE rotation_digest=? AND old_refresh_digest=?",
			env.Digest(t, id), env.Digest(t, env.Grant.RefreshToken))
	}

	status, g1 := post(body(env.Grant.RefreshToken, true))
	if status != 200 || keys(g1) != grantKeys || opRows() != 1 {
		t.Fatalf("4-field first ISSUE: %d %v ops %d", status, g1, opRows())
	}
	status, g2 := post(body(env.Grant.RefreshToken, true))
	if status != 200 || keys(g2) != grantKeys || g2["access_token"] == g1["access_token"] {
		t.Fatalf("4-field sibling: %d %v", status, g2)
	}
	if n := env.Count(t, "SELECT mint_count FROM instance_rotation_ops"); n != 2 {
		t.Fatalf("mint_count %d", n)
	}
	// Legacy 3-field on G1's refresh: normal rotation (and confirms g1).
	status, next := post(body(g1["refresh_token"].(string), false))
	if status != 200 || keys(next) != grantKeys {
		t.Fatalf("legacy rotate: %d %v", status, next)
	}
	if n := env.Count(t, "SELECT count(*) FROM instance_rotation_ops WHERE state='CONFIRMED' AND confirmed_generation=1"); n != 1 {
		t.Fatalf("legacy refresh of g1 did not confirm: %d", n)
	}
	// Legacy 3-field replay of the used G1 refresh still revokes.
	status, out := post(body(g1["refresh_token"].(string), false))
	if status != 400 || keys(out) != "error" || out["error"] != "invalid_grant" {
		t.Fatalf("legacy replay: %d %v", status, out)
	}
	if n := env.Count(t, "SELECT count(*) FROM instance_identity_devices WHERE revoked_at IS NOT NULL"); n != 1 {
		t.Fatalf("legacy replay did not revoke: %d", n)
	}
}
