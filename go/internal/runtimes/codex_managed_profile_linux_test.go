//go:build linux

package runtimes

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"openwises/platform/internal/codexnative"
	"openwises/platform/internal/codexownership"
	"openwises/platform/internal/codexprocess"
	"openwises/platform/internal/gatewayplan"
	"openwises/platform/internal/testsupport"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestCodexManagedCompletionRealSealingAndAccountGate(t *testing.T) {
	for _, auth := range []bool{false, true} {
		name := "success"
		if auth {
			name = "account-conflict-no-seal"
		}
		t.Run(name, func(t *testing.T) {
			req, root := nativeConfigFixture(t)
			peer := &inertNativePeer{t: t, req: req, accountAuth: auth}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			for _, dir := range []string{".local", ".local/share", ".local/share/code-server", ".local/share/code-server/User", ".local/share/code-server/Machine"} {
				if e := os.Mkdir(filepath.Join(root, dir), 0755); e != nil {
					t.Fatal(e)
				}
				if e := os.Chown(filepath.Join(root, dir), req.Context.UID, req.Context.GID); e != nil {
					t.Fatal(e)
				}
			}
			for _, kind := range []string{"User", "Machine"} {
				p := filepath.Join(root, ".local/share/code-server", kind, "settings.json")
				if e := os.WriteFile(p, []byte(`{"unknown":{"preserve":true},"opaqueCounter":9007199254740993}`), 0600); e != nil {
					t.Fatal(e)
				}
				if e := os.Chown(p, req.Context.UID, req.Context.GID); e != nil {
					t.Fatal(e)
				}
			}
			managed := CodexManagedProfileRequest{Configuration: req, OwnKey: "synthetic-existing-own-key"}
			install := func(context.Context, *codexLockedFiles) (string, bool, error) {
				path := filepath.Join(root, LegacyCodexLauncherPath)
				if e := os.WriteFile(path, []byte("# inert fixture only; never executed or production accepted\n"), 0700); e != nil {
					return "", false, e
				}
				if e := os.Chown(path, req.Context.UID, req.Context.GID); e != nil {
					return "", false, e
				}
				return path, true, nil
			}
			result, e := applyCodexNativeAndComplete(ctx, req, peer.open, codexManagedCompletion(ctx, managed, peer.open, install))
			peer.join()
			if auth {
				if e != codexownership.ErrNativeAuthenticationConflict {
					t.Fatal("account conflict must refuse seal", e)
				}
				if _, e = os.Stat(filepath.Join(root, LegacyCodexMarkerPath)); !os.IsNotExist(e) {
					t.Fatal("no seal on failed account")
				}
				return
			}
			if e != nil || result.Status != "configured_only" {
				t.Fatal("completion", result, e)
			}
			state, e := req.Codec.InspectFiles(req.Context)
			if e != nil || state.ConfigurationOwner != "platform" {
				t.Fatal("actual AES-GCM adoption", e)
			}
			raw, e := os.ReadFile(filepath.Join(root, LegacyCodexProviderPath))
			if e != nil || !bytes.Contains(raw, []byte(managed.OwnKey)) {
				t.Fatal("actual provider file", e)
			}
			for _, kind := range []string{"User", "Machine"} {
				path := filepath.Join(root, ".local/share/code-server", kind)
				info, e := os.Stat(path)
				if e != nil || info.Mode().Perm() != 0755 {
					t.Fatal("existing parent mode changed", e)
				}
				raw, e := os.ReadFile(filepath.Join(path, "settings.json"))
				var v map[string]any
				if e != nil || json.Unmarshal(raw, &v) != nil || v["unknown"].(map[string]any)["preserve"] != true || v["chatgpt.cliExecutable"] != filepath.Join(root, LegacyCodexLauncherPath) {
					t.Fatal("existing settings lost", e)
				}
			}
			for _, kind := range []string{"User", "Machine"} {
				raw, e := os.ReadFile(filepath.Join(root, ".local/share/code-server", kind, "settings.json"))
				var preserved map[string]json.RawMessage
				if e != nil || json.Unmarshal(raw, &preserved) != nil || string(preserved["opaqueCounter"]) != "9007199254740993" {
					t.Fatal("unknown large integer changed", e)
				}
			}
			if peer.batches != 1 || peer.opens != 4 {
				t.Fatal("actual scoped config/account read sequence", peer.opens, peer.batches)
			}
			encoded, _ := json.Marshal(managed)
			if bytes.Contains(encoded, []byte(managed.OwnKey)) {
				t.Fatal("key serialization leak")
			}
		})
	}
}

func TestCodexManagedPreflightReadOnlyBeforeOwnKey(t *testing.T) {
	req, root := nativeConfigFixture(t)
	if e := PreflightManagedCodexProfile(req); e != nil {
		t.Fatal(e)
	}
	files, e := os.ReadDir(root)
	if e != nil || len(files) != 0 {
		t.Fatal("preflight created private files or locks", e)
	}
	req.Model = "not-permitted"
	if e := PreflightManagedCodexProfile(req); e == nil {
		t.Fatal("invalid server model accepted")
	}
	files, e = os.ReadDir(root)
	if e != nil || len(files) != 0 {
		t.Fatal("failed preflight mutated filesystem", e)
	}
}

func TestCodexManagedPublicMissingArtifactNoSideEffects(t *testing.T) {
	configuration, root := nativeConfigFixture(t)
	factory, e := codexprocess.New(nil, nil)
	if e != nil {
		t.Fatal(e)
	}
	configuration.Factory = factory
	result, e := ApplyManagedCodexProfile(context.Background(), CodexManagedProfileRequest{Configuration: configuration, OwnKey: "synthetic-existing-key"})
	if e != codexprocess.ErrBinary || result.Status != "" || len(result.ChangedPaths) != 0 {
		t.Fatal("missing genuine build artifact must fail before mutation", e, result)
	}
	files, e := os.ReadDir(root)
	if e != nil || len(files) != 0 {
		t.Fatal("missing artifact caused bootstrap/lock/credential writes", e)
	}
}

func TestCodexManagedRealBuiltArtifact(t *testing.T) {
	path, pin := os.Getenv("OPENWISES_TEST_LAUNCHER"), os.Getenv("OPENWISES_TEST_LAUNCHER_SHA256")
	if path == "" && pin == "" {
		path, pin = testsupport.BuildScopedLauncher(t)
	} else if path == "" || pin == "" {
		t.Fatal("external launcher fixture requires both actual path and digest")
	}
	file, e := os.Open(path)
	if e != nil {
		t.Fatal(e)
	}
	artifact, e := codexprocess.LoadLauncherArtifact(file, pin)
	file.Close()
	if e != nil {
		t.Fatal(e)
	}
	if artifact.Size() <= MaxSettingsBytes || artifact.Size() > codexprocess.MaxLauncherBytes {
		t.Fatal("fixture must exercise real full-size Go launcher")
	}
	binary, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	configuration, root := nativeConfigFixture(t)
	managed := CodexManagedProfileRequest{Configuration: configuration, OwnKey: "synthetic-existing-own-key", Artifact: artifact}
	peer := &inertNativePeer{t: t, req: configuration}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	install := func(_ context.Context, files *codexLockedFiles) (string, bool, error) {
		if _, exists, e := codexLauncherPreimage(files); e != nil || exists {
			t.Fatal("fresh preimage", e)
		}
		target := filepath.Join(root, LegacyCodexLauncherPath)
		if e := os.WriteFile(target, binary, 0700); e != nil {
			return "", false, e
		}
		if e := os.Chown(target, configuration.Context.UID, configuration.Context.GID); e != nil {
			return "", true, e
		}
		observed, exists, e := codexLauncherPreimage(files)
		if e != nil || !exists || observed != artifact.SHA256() {
			t.Fatal("actual full-size code CAS binding", e)
		}
		return target, true, nil
	}
	result, e := applyCodexNativeAndComplete(ctx, configuration, peer.open, codexManagedCompletion(ctx, managed, peer.open, install))
	peer.join()
	if e != nil || result.Status != "configured_only" {
		t.Fatal("real artifact completion", e, result)
	}
	state, e := configuration.Codec.InspectFiles(configuration.Context)
	if e != nil || state.ConfigurationOwner != "platform" {
		t.Fatal("actual full-size binding/seal", e)
	}
	// This control never executes the installed binary or a native CLI. The
	// synthetic protocol stream proves orchestration, not native authenticity.
}

type codexCloseFailureStream struct{ io.ReadWriteCloser }

func (s codexCloseFailureStream) Close() error {
	s.ReadWriteCloser.Close()
	return errors.New("synthetic unconfirmed process shutdown")
}
func TestCodexManagedCloseFailureRefusesSeal(t *testing.T) {
	req, root := nativeConfigFixture(t)
	opened, batches, completed := 0, 0, false
	done := make(chan struct{})
	open := func(ctx context.Context) (*codexnative.Client, error) {
		opened++
		a, b := net.Pipe()
		go func() {
			defer close(done)
			defer b.Close()
			decoder := json.NewDecoder(b)
			encoder := json.NewEncoder(b)
			for {
				var message struct {
					ID     json.RawMessage `json:"id"`
					Method string          `json:"method"`
				}
				if decoder.Decode(&message) != nil {
					return
				}
				if len(message.ID) == 0 {
					continue
				}
				result := any(map[string]any{})
				switch message.Method {
				case "initialize":
				case "config/read":
					result = map[string]any{"config": map[string]any{}, "layers": []any{}}
				case "config/batchWrite":
					batches++
					t.Error("must stop before batch on failed initial process close")
					return
				default:
					t.Error("unexpected method")
					return
				}
				if encoder.Encode(map[string]any{"jsonrpc": "2.0", "id": message.ID, "result": result}) != nil {
					return
				}
			}
		}()
		c, e := codexnative.New(codexCloseFailureStream{a}, &codexnative.Options{Enabled: true, Workspace: filepath.Join(root, "workspace")})
		if e != nil {
			return nil, e
		}
		if e = c.Initialize(ctx); e != nil {
			c.Close()
			return nil, e
		}
		return c, nil
	}
	complete := func(*codexLockedFiles, gatewayplan.ConfigPlan) error { completed = true; return nil }
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	result, e := applyCodexNativeAndComplete(ctx, req, open, complete)
	if opened != 1 {
		t.Fatalf("close control never reached its peer: opens=%d error=%v", opened, e)
	}
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal("inert close peer did not finish within its bounded context")
	}
	if !errors.Is(e, codexnative.ErrTransport) || !result.OutcomeUnknown || completed || opened != 1 || batches != 0 {
		t.Fatal("unknown close must stop before later write/seal", e, result, opened, batches)
	}
	if _, e = os.Stat(filepath.Join(root, LegacyCodexMarkerPath)); !os.IsNotExist(e) {
		t.Fatal("seal exists after unknown close")
	}
}
