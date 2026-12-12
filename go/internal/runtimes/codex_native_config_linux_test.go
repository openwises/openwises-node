//go:build linux

package runtimes

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"openwises/platform/internal/testsupport"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"testing"

	toml "github.com/pelletier/go-toml/v2"
	"openwises/platform/internal/codexnative"
	"openwises/platform/internal/codexownership"
)

func nativeConfigFixture(t *testing.T) (CodexNativeConfigRequest, string) {
	t.Helper()
	root := testsupport.NewPrivateTemp(t)
	uid, gid := os.Getuid(), os.Getgid()
	if uid == 0 {
		uid, gid = 1000, 1000
	}
	if e := os.Chmod(root, 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.Chown(root, uid, gid); e != nil {
		t.Fatal(e)
	}
	codec, e := codexownership.NewServiceMarkerCodec(bytes.Repeat([]byte{0x42}, 32))
	if e != nil {
		t.Fatal(e)
	}
	return CodexNativeConfigRequest{Context: codexownership.FileContext{Home: root, UID: uid, GID: gid, Sysuser: "openwises_test", OwnerID: "42", PortalOrigin: "https://gateway.example.com"}, Codec: codec, GatewayPublicURL: "https://gateway.example.com", Model: "synthetic-model", PermittedModels: []string{"synthetic-model"}, ProviderSupportsResponses: true}, root
}

type inertNativePeer struct {
	accountAuth    bool
	t              *testing.T
	req            CodexNativeConfigRequest
	mu             sync.Mutex
	opens, batches int
	neverVersion   bool
	expectedEdits  int
	done           []chan struct{}
}

func (p *inertNativePeer) open(ctx context.Context) (*codexnative.Client, error) {
	p.mu.Lock()
	p.opens++
	n := p.opens
	p.mu.Unlock()
	a, b := net.Pipe()
	done := make(chan struct{})
	p.done = append(p.done, done)
	go func() {
		defer close(done)
		defer b.Close()
		decoder := json.NewDecoder(bufio.NewReader(b))
		encoder := json.NewEncoder(b)
		for {
			var message struct {
				ID     json.RawMessage `json:"id"`
				Method string          `json:"method"`
				Params json.RawMessage `json:"params"`
			}
			if e := decoder.Decode(&message); e != nil {
				if e != io.EOF && ctx.Err() == nil {
					p.t.Log("inert peer stream closed:", e)
				}
				return
			}
			if len(message.ID) == 0 {
				continue
			}
			result := any(map[string]any{})
			switch message.Method {
			case "initialize":
			case "config/read":
				raw, e := os.ReadFile(filepath.Join(p.req.Context.Home, CodexConfigPath))
				if e != nil && !os.IsNotExist(e) {
					p.t.Error(e)
					return
				}
				cfg := map[string]any{}
				if e = toml.Unmarshal(raw, &cfg); e != nil {
					p.t.Error(e)
					return
				}
				layers := []any{}
				if !p.neverVersion && n > 1 {
					layers = append(layers, map[string]any{"name": map[string]any{"type": "user"}, "version": "synthetic-read-derived-version", "config": cfg})
				}
				result = map[string]any{"config": cfg, "layers": layers}
			case "account/read":
				var params struct {
					Refresh bool `json:"refreshToken"`
				}
				if json.Unmarshal(message.Params, &params) != nil || params.Refresh {
					p.t.Error("account fixed wire")
					return
				}
				result = map[string]any{"account": nil, "requiresOpenaiAuth": p.accountAuth}
			case "config/batchWrite":
				var params struct {
					ExpectedVersion string `json:"expectedVersion"`
					Reload          bool   `json:"reloadUserConfig"`
					Edits           []struct {
						KeyPath string `json:"keyPath"`
						Value   any    `json:"value"`
						Merge   string `json:"mergeStrategy"`
					} `json:"edits"`
				}
				count := p.expectedEdits
				if count == 0 {
					count = 7
				}
				if json.Unmarshal(message.Params, &params) != nil || params.ExpectedVersion != "synthetic-read-derived-version" || params.Reload || len(params.Edits) != count {
					p.t.Error("wrong actual version-bound wire")
					return
				}
				raw, e := os.ReadFile(filepath.Join(p.req.Context.Home, CodexConfigPath))
				if e != nil {
					p.t.Error(e)
					return
				}
				cfg := map[string]any{}
				if toml.Unmarshal(raw, &cfg) != nil {
					p.t.Error("fixture TOML")
					return
				}
				for _, edit := range params.Edits {
					if edit.Merge != "replace" {
						p.t.Error("merge")
						return
					}
					switch edit.KeyPath {
					case "model", "model_provider", "web_search", "approval_policy", "sandbox_mode":
						cfg[edit.KeyPath] = edit.Value
					case "sandbox_workspace_write.network_access":
						settings, _ := cfg["sandbox_workspace_write"].(map[string]any)
						if settings == nil {
							settings = map[string]any{}
						}
						settings["network_access"] = edit.Value
						cfg["sandbox_workspace_write"] = settings
					case "model_providers.openwises":
						cfg["model_providers"] = map[string]any{"openwises": edit.Value}
					default:
						p.t.Error("unexpected edit")
						return
					}
				}
				output, e := toml.Marshal(cfg)
				if e != nil {
					p.t.Error(e)
					return
				}
				path := filepath.Join(p.req.Context.Home, CodexConfigPath)
				if e = os.WriteFile(path, output, 0600); e != nil {
					p.t.Error(e)
					return
				}
				if e = os.Chown(path, p.req.Context.UID, p.req.Context.GID); e != nil {
					p.t.Error(e)
					return
				}
				p.mu.Lock()
				p.batches++
				p.mu.Unlock()
			default:
				p.t.Error("unexpected inert method", message.Method)
				return
			}
			if e := encoder.Encode(map[string]any{"jsonrpc": "2.0", "id": message.ID, "result": result}); e != nil {
				return
			}
		}
	}()
	c, e := codexnative.New(a, &codexnative.Options{Enabled: true, Workspace: filepath.Join(p.req.Context.Home, "workspace")})
	if e != nil {
		return nil, e
	}
	if e = c.Initialize(ctx); e != nil {
		c.Close()
		return nil, e
	}
	return c, nil
}
func (p *inertNativePeer) join() {
	for _, done := range p.done {
		<-done
	}
}
func TestCodexNativeConfigActualBootstrapVersionAndReadback(t *testing.T) {
	req, root := nativeConfigFixture(t)
	peer := &inertNativePeer{t: t, req: req}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	result, e := applyCodexNativeConfiguration(ctx, req, peer.open)
	peer.join()
	if e != nil {
		t.Fatal(e)
	}
	if result.Status != "native_configuration_only" || result.OutcomeUnknown || len(result.ChangedPaths) != 1 || result.ChangedPaths[0] != CodexConfigPath {
		t.Fatal("wrong scoped progress", result)
	}
	if peer.opens != 3 || peer.batches != 1 {
		t.Fatal("missing real reopen/bootstrap/batch", peer.opens, peer.batches)
	}
	raw, e := os.ReadFile(filepath.Join(root, CodexConfigPath))
	if e != nil {
		t.Fatal(e)
	}
	cfg, e := decodeCodexTOML(raw)
	if e != nil || cfg["model"] != "synthetic-model" {
		t.Fatal("actual file", e)
	}
	if cfg["web_search"] != "live" || cfg["approval_policy"] != "on-request" || cfg["sandbox_mode"] != "workspace-write" || cfg["sandbox_workspace_write"].(map[string]any)["network_access"] != true {
		t.Fatal("real native transaction did not write product defaults")
	}
	if _, e = os.Stat(filepath.Join(root, LegacyCodexMarkerPath)); !os.IsNotExist(e) {
		t.Fatal("config-only transaction must not fabricate seal")
	}
	if _, e = req.Codec.InspectFiles(req.Context); e == nil {
		t.Fatal("unsealed config must not acquire platform ownership")
	}
}
func TestCodexNativeConfigNeverManufacturesVersion(t *testing.T) {
	req, root := nativeConfigFixture(t)
	peer := &inertNativePeer{t: t, req: req, neverVersion: true}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	result, e := applyCodexNativeConfiguration(ctx, req, peer.open)
	peer.join()
	if e != codexnative.ErrVersion || peer.batches != 0 || peer.opens != 2 {
		t.Fatal("version must come from actual read", e, peer.batches, peer.opens)
	}
	if len(result.ChangedPaths) != 1 {
		t.Fatal("bootstrap partial progress must be reported", result)
	}
	if _, e = os.Stat(filepath.Join(root, LegacyCodexMarkerPath)); !os.IsNotExist(e) {
		t.Fatal("no seal on missing version")
	}
}

func TestCodexNativeDefaultsPreserveExplicitPolicy(t *testing.T) {
	req, root := nativeConfigFixture(t)
	dir := filepath.Join(root, ".codex")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(dir, req.Context.UID, req.Context.GID); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "config.toml")
	raw := []byte("web_search='disabled'\napproval_policy='on-request'\nsandbox_mode='read-only'\n[sandbox_workspace_write]\nnetwork_access=false\nwritable_roots=['/explicit/project']\n")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(path, req.Context.UID, req.Context.GID); err != nil {
		t.Fatal(err)
	}
	before, err := decodeCodexTOML(raw)
	if err != nil {
		t.Fatal(err)
	}
	peer := &inertNativePeer{t: t, req: req, expectedEdits: 3}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if _, err = applyCodexNativeConfiguration(ctx, req, peer.open); err != nil {
		t.Fatal(err)
	}
	peer.join()
	raw, err = os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	after, err := decodeCodexTOML(raw)
	if err != nil || !reflect.DeepEqual(codexOther(before), codexOther(after)) {
		t.Fatal("actual native transaction replaced an explicit policy", err)
	}
}
