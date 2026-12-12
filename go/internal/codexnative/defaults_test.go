package codexnative

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
)

func defaultsPeer(t *testing.T, user any, count int) *Client {
	t.Helper()
	c, _ := newProtocolPeer(t, func(p *protocolPeer) error {
		if err := p.initialize(); err != nil {
			return err
		}
		read, err := p.request("config/read")
		if err != nil {
			return err
		}
		layer := map[string]any{"name": map[string]any{"type": "user"}, "version": "synthetic-defaults-version"}
		if user != nil {
			layer["config"] = user
		}
		raw, _ := json.Marshal(map[string]any{"config": map[string]any{}, "layers": []any{layer}})
		if err = p.reply(read["id"], string(raw)); err != nil {
			return err
		}
		write, err := p.request("config/batchWrite")
		if err != nil {
			return err
		}
		params := write["params"].(map[string]any)
		if params["expectedVersion"] != "synthetic-defaults-version" || params["reloadUserConfig"] != false || len(params["edits"].([]any)) != count {
			return errors.New("defaults lost the native version-bound wire contract")
		}
		return p.reply(write["id"], `{"status":"ok","version":"next-synthetic-version"}`)
	})
	return c
}

func TestWorkspaceDefaultsActualNativeWire(t *testing.T) {
	c := defaultsPeer(t, map[string]any{}, 7)
	ctx := context.Background()
	if err := c.Initialize(ctx); err != nil {
		t.Fatal(err)
	}
	snapshot, err := c.ReadConfig(ctx)
	if err != nil {
		t.Fatal(err)
	}
	edits := append(fixtureEdits(), Edit{"web_search", json.RawMessage(`"live"`)}, Edit{"approval_policy", json.RawMessage(`"on-request"`)}, Edit{"sandbox_mode", json.RawMessage(`"workspace-write"`)}, Edit{"sandbox_workspace_write.network_access", json.RawMessage(`true`)})
	if _, err = c.BatchWrite(ctx, snapshot, edits); err != nil {
		t.Fatal(err)
	}
	if _, err = c.BatchWrite(ctx, snapshot, edits); !errors.Is(err, ErrVersion) {
		t.Fatal("defaults may not replay a consumed snapshot", err)
	}
}

func TestWorkspaceDefaultsPreserveExplicitNativeUserChoices(t *testing.T) {
	cases := []struct {
		name, key, value string
		user             any
	}{
		{"search-disabled", "web_search", `"live"`, map[string]any{"web_search": "disabled"}},
		{"explicit-approval", "approval_policy", `"on-request"`, map[string]any{"approval_policy": "never"}},
		{"read-only", "sandbox_mode", `"workspace-write"`, map[string]any{"sandbox_mode": "read-only"}},
		{"network-disabled", "sandbox_workspace_write.network_access", `true`, map[string]any{"sandbox_workspace_write": map[string]any{"network_access": false}}},
		{"read-only-network", "sandbox_workspace_write.network_access", `true`, map[string]any{"sandbox_mode": "read-only"}},
		{"named-profile", "sandbox_mode", `"workspace-write"`, map[string]any{"default_permissions": ":read-only"}},
		{"named-policy", "sandbox_workspace_write.network_access", `true`, map[string]any{"permissions": map[string]any{}}},
		{"unknown-table", "sandbox_workspace_write.network_access", `true`, map[string]any{"sandbox_workspace_write": "keep"}},
		{"unobserved-user-values", "web_search", `"live"`, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := defaultsPeer(t, tc.user, 3)
			ctx := context.Background()
			if err := c.Initialize(ctx); err != nil {
				t.Fatal(err)
			}
			snapshot, err := c.ReadConfig(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = c.BatchWrite(ctx, snapshot, append(fixtureEdits(), Edit{tc.key, json.RawMessage(tc.value)})); !errors.Is(err, ErrInput) {
				t.Fatal("explicit choice was overwritten", err)
			}
			// A rejected input sends no RPC and does not consume the snapshot.
			if _, err = c.BatchWrite(ctx, snapshot, fixtureEdits()); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestWorkspaceDefaultsCannotBecomeArbitraryPolicyOverrides(t *testing.T) {
	for _, edit := range []Edit{{"web_search", json.RawMessage(`"cached"`)}, {"approval_policy", json.RawMessage(`"never"`)}, {"sandbox_mode", json.RawMessage(`"danger-full-access"`)}, {"sandbox_workspace_write.network_access", json.RawMessage(`false`)}, {"sandbox_workspace_write.writable_roots", json.RawMessage(`["/"]`)}} {
		t.Run(edit.KeyPath, func(t *testing.T) {
			c := defaultsPeer(t, map[string]any{}, 3)
			ctx := context.Background()
			if err := c.Initialize(ctx); err != nil {
				t.Fatal(err)
			}
			snapshot, err := c.ReadConfig(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = c.BatchWrite(ctx, snapshot, append(fixtureEdits(), edit)); !errors.Is(err, ErrInput) {
				t.Fatal("arbitrary policy accepted", err)
			}
			if _, err = c.BatchWrite(ctx, snapshot, fixtureEdits()); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestDefaultsOnlyMethodNeverWritesTheProvider(t *testing.T) {
	c, _ := newProtocolPeer(t, func(p *protocolPeer) error {
		if err := p.initialize(); err != nil {
			return err
		}
		read, err := p.request("config/read")
		if err != nil {
			return err
		}
		if err = p.reply(read["id"], configFixture); err != nil {
			return err
		}
		write, err := p.request("config/batchWrite")
		if err != nil {
			return err
		}
		params := write["params"].(map[string]any)
		edits := params["edits"].([]any)
		if len(edits) != 4 || params["expectedVersion"] != "synthetic-version-1" || params["reloadUserConfig"] != false {
			return errors.New("defaults-only write lost fixed native contract")
		}
		for _, raw := range edits {
			key := raw.(map[string]any)["keyPath"]
			if key == "model" || key == "model_provider" || key == "model_providers.openwises" {
				return errors.New("defaults-only method rewrote provider data")
			}
		}
		return p.reply(write["id"], `{"status":"ok","version":"next-version"}`)
	})
	ctx := context.Background()
	if err := c.Initialize(ctx); err != nil {
		t.Fatal(err)
	}
	snapshot, err := c.ReadConfig(ctx)
	if err != nil {
		t.Fatal(err)
	}
	changed, err := c.ApplyWorkspaceDefaults(ctx, snapshot)
	if err != nil || !changed {
		t.Fatal("fixed defaults-only method", changed, err)
	}
}

func TestDefaultsOnlyNoOpPreservesTheNativeSnapshot(t *testing.T) {
	user := map[string]any{"web_search": "disabled", "approval_policy": "on-request", "sandbox_mode": "read-only"}
	c := defaultsPeer(t, user, 3)
	ctx := context.Background()
	if err := c.Initialize(ctx); err != nil {
		t.Fatal(err)
	}
	snapshot, err := c.ReadConfig(ctx)
	if err != nil {
		t.Fatal(err)
	}
	changed, err := c.ApplyWorkspaceDefaults(ctx, snapshot)
	if err != nil || changed {
		t.Fatal("explicit policy was not a no-op", changed, err)
	}
	if _, err = c.BatchWrite(ctx, snapshot, fixtureEdits()); err != nil {
		t.Fatal("no-op consumed or wrote the snapshot", err)
	}
}
