//go:build linux

package runtimes

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"openwises/platform/internal/gatewayplan"
)

func TestCodexDefaultsAreMissingValuesOnly(t *testing.T) {
	cases := []struct {
		name, input string
		want        int
	}{
		{"new", "", 4},
		{"explicit-read-only", "sandbox_mode='read-only'\nweb_search='disabled'\napproval_policy='on-request'", 0},
		{"explicit-policy", "sandbox_mode='workspace-write'\nweb_search='cached'\napproval_policy='never'\n[sandbox_workspace_write]\nnetwork_access=false\nwritable_roots=['/only/this']", 0},
		{"named-permission-profile", "default_permissions=':read-only'", 2},
		{"named-and-legacy-policy", "default_permissions=':read-only'\nsandbox_mode='workspace-write'", 2},
		{"named-permission-policies", "[permissions.my_project]\n", 2},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			before, err := decodeCodexTOML([]byte(tc.input))
			if err != nil {
				t.Fatal(err)
			}
			plan := codexPlanDefaults(gatewayplan.ConfigPlan{}, before)
			if len(plan.Edits) != tc.want {
				t.Fatalf("defaults count %d want %d", len(plan.Edits), tc.want)
			}
			after, err := plannedCodexMap(before, plan)
			if err != nil {
				t.Fatal(err)
			}
			for key, value := range before {
				if !reflect.DeepEqual(value, after[key]) {
					t.Fatalf("explicit %s changed", key)
				}
			}
			if len(codexPlanDefaults(gatewayplan.ConfigPlan{}, after).Edits) != 0 {
				t.Fatal("defaults are not idempotent")
			}
		})
	}
}

func TestCodexFileAdapterAndNativePlannerShareNetworkDefaults(t *testing.T) {
	r := codexRequest(t)
	if _, err := ApplyCodexConfigFile(r); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(r.Root, CodexConfigPath))
	if err != nil {
		t.Fatal(err)
	}
	after, err := decodeCodexTOML(raw)
	if err != nil {
		t.Fatal(err)
	}
	if after["web_search"] != "live" || after["approval_policy"] != "on-request" || after["sandbox_mode"] != "workspace-write" || after["sandbox_workspace_write"].(map[string]any)["network_access"] != true {
		t.Fatal("actual private file missed defaults")
	}
	if _, extra := after["sandbox_workspace_write"].(map[string]any)["writable_roots"]; extra {
		t.Fatal("default must not expand filesystem roots")
	}
}
