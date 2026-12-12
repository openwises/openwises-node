//go:build linux

package codexprocess

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"openwises/platform/internal/codexnative"
)

type preferenceStamp struct {
	dev, ino, links   uint64
	mode, uid, gid    uint32
	size              int64
	modified, changed syscall.Timespec
}
type preferenceFile struct {
	raw  []byte
	stat preferenceStamp
}

func preferenceStat(s *syscall.Stat_t) preferenceStamp {
	return preferenceStamp{uint64(s.Dev), uint64(s.Ino), uint64(s.Nlink), s.Mode, s.Uid, s.Gid, s.Size, s.Mtim, s.Ctim}
}

func privatePreferenceFile(root *os.File, uid uint32, path string, maximum int64) (preferenceFile, error) {
	f, err := openAt(root, strings.Split(path, "/"), uid, false, true)
	if err != nil {
		return preferenceFile{}, err
	}
	defer f.Close()
	before, err := checked(f, uid, false, true)
	if err != nil || before.Size < 0 || before.Size > maximum {
		return preferenceFile{}, ErrStorage
	}
	raw, err := io.ReadAll(io.LimitReader(f, maximum+1))
	after, checkErr := checked(f, uid, false, true)
	if err != nil || checkErr != nil || int64(len(raw)) != before.Size || preferenceStat(before) != preferenceStat(after) {
		return preferenceFile{}, ErrStorage
	}
	return preferenceFile{raw, preferenceStat(before)}, nil
}

func samePreferenceFile(a, b preferenceFile) bool {
	return a.stat == b.stat && bytes.Equal(a.raw, b.raw)
}

func terminalPreferencesLocks(ctx context.Context, root *os.File, uid uint32) ([]*os.File, error) {
	var locks []*os.File
	fail := func() ([]*os.File, error) { closePreferencesLocks(locks); return nil, ErrStorage }
	// Same names and order as the service's managed-profile transaction.
	for _, path := range []string{".openwises-runtime-settings.lock", ".codex/openwises/setup.lock"} {
		parts := strings.Split(path, "/")
		parent := root
		if len(parts) > 1 {
			var err error
			parent, err = openAt(root, parts[:len(parts)-1], uid, true, true)
			if err != nil {
				return fail()
			}
		}
		fd, err := syscall.Openat(int(parent.Fd()), parts[len(parts)-1], syscall.O_RDWR|syscall.O_CREAT|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0600)
		if parent != root {
			parent.Close()
		}
		if err != nil {
			return fail()
		}
		lock := os.NewFile(uintptr(fd), "own-codex-preferences-lock")
		if _, err = checked(lock, uid, false, true); err != nil {
			lock.Close()
			return fail()
		}
		locks = append(locks, lock)
		for {
			if err = syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB); err == nil {
				break
			}
			if err != syscall.EWOULDBLOCK && err != syscall.EAGAIN {
				return fail()
			}
			select {
			case <-ctx.Done():
				return fail()
			case <-time.After(20 * time.Millisecond):
			}
		}
	}
	return locks, nil
}

func closePreferencesLocks(locks []*os.File) {
	for n := len(locks) - 1; n >= 0; n-- {
		syscall.Flock(int(locks[n].Fd()), syscall.LOCK_UN)
		locks[n].Close()
	}
}

func scopedProviderSnapshot(snapshot codexnative.Snapshot, provider privateProvider) error {
	raw, err := snapshot.UserConfigJSON()
	if err != nil {
		return ErrScoped
	}
	var user struct {
		Model     string `json:"model"`
		Provider  string `json:"model_provider"`
		Providers map[string]struct {
			Base         string `json:"base_url"`
			Wire         string `json:"wire_api"`
			Environment  string `json:"env_key"`
			RequiresAuth *bool  `json:"requires_openai_auth"`
		} `json:"model_providers"`
	}
	if json.Unmarshal(raw, &user) != nil || user.Model == "" || user.Provider != "openwises" {
		return ErrScoped
	}
	p, exists := user.Providers["openwises"]
	if !exists || p.Base != provider.base || p.Wire != "responses" || p.Environment != ScopedEnvironmentKey || p.RequiresAuth == nil || *p.RequiresAuth {
		return ErrScoped
	}
	return nil
}

// Before a new interactive invocation, fill only four absent preferences in
// this already-unprivileged user's private Codex profile. No credential/model/
// provider/marker is written, and no ownership verdict or service seal is minted.
// It returns the profile's configured model (node 1.0.39: default_model_linux.go).
func refreshTerminalDefaults(root, native *os.File, account osAccount) (configured string, err error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	locks, err := terminalPreferencesLocks(ctx, root, account.uid)
	if err != nil {
		return "", err
	}
	defer closePreferencesLocks(locks)
	if err = noPersonalAuth(root, account.uid); err != nil {
		return "", err
	}
	provider, err := loadProvider(root, account.uid)
	if err != nil {
		return "", err
	}
	bindings := map[string]preferenceFile{}
	for _, path := range []string{".codex/openwises/provider.json", ".codex/openwises/managed.json", LauncherRelativePath} {
		value, err := privatePreferenceFile(root, account.uid, path, MaxLauncherBytes)
		if err != nil || len(value.raw) == 0 {
			return "", ErrStorage
		}
		bindings[path] = value
	}
	beforeFile, err := privatePreferenceFile(root, account.uid, ".codex/config.toml", 4<<20)
	if err != nil {
		return "", err
	}
	// ~/workspace is the seat's own directory or, since node 1.0.28, the account workspace bind-mounted
	// there (root, 2770, owa_ group): openAt's owner check refused the latter, so every terminal Codex
	// launch failed with "scoped launch failed" on nodes with account workspaces.
	workspace, err := openWorkspace(root, account.uid)
	if err != nil {
		return "", err
	}
	defer workspace.Close()
	open := func() (*codexnative.Client, error) {
		// Direct verified native FD; never call the shim/scoped app-server again.
		process, err := startOwned(ctx, native, workspace, Identity{home: account.home, uid: account.uid, gid: account.gid}, 300*time.Millisecond)
		if err != nil {
			return nil, err
		}
		client, err := codexnative.New(process, &codexnative.Options{Enabled: true, Workspace: filepath.Join(account.home, "workspace"), Timeout: 10 * time.Second})
		if err != nil {
			process.Close()
			return nil, err
		}
		if err = client.Initialize(ctx); err != nil {
			client.Close()
			return nil, err
		}
		return client, nil
	}
	client, err := open()
	if err != nil {
		return "", err
	}
	defer func() {
		if client != nil {
			client.Close()
		}
	}()
	before, err := client.ReadConfig(ctx)
	if err != nil {
		return "", err
	}
	if err = scopedProviderSnapshot(before, provider); err != nil {
		return "", err
	}
	configured = snapshotModel(before)
	current, err := privatePreferenceFile(root, account.uid, ".codex/config.toml", 4<<20)
	if err != nil || !samePreferenceFile(beforeFile, current) {
		return "", ErrStorage
	}
	changed, err := client.ApplyWorkspaceDefaults(ctx, before)
	if err != nil {
		return "", err
	} // Includes unknown outcomes: no retry or TUI.
	if err = client.Close(); err != nil {
		return "", err
	}
	client = nil
	written, err := privatePreferenceFile(root, account.uid, ".codex/config.toml", 4<<20)
	if err != nil {
		return "", err
	}
	if changed {
		client, err = open()
		if err != nil {
			return "", err
		}
		after, err := client.ReadConfig(ctx)
		if err != nil {
			return "", err
		}
		if err = scopedProviderSnapshot(after, provider); err != nil {
			return "", err
		}
		if err = codexnative.CheckWorkspaceDefaultsReadback(before, after); err != nil {
			return "", err
		}
		if err = client.Close(); err != nil {
			return "", err
		}
		client = nil
	} else if !samePreferenceFile(beforeFile, written) {
		return "", ErrStorage
	}
	current, err = privatePreferenceFile(root, account.uid, ".codex/config.toml", 4<<20)
	if err != nil || !samePreferenceFile(written, current) {
		return "", ErrStorage
	}
	for path, old := range bindings {
		current, err := privatePreferenceFile(root, account.uid, path, MaxLauncherBytes)
		if err != nil || !samePreferenceFile(old, current) {
			return "", ErrStorage
		}
	}
	return configured, noPersonalAuth(root, account.uid)
}

func terminalInvocation(args []string) bool {
	if len(args) >= 2 && (args[0] == "--model" || args[0] == "-m") {
		args = args[2:]
	}
	_, terminal := terminalArguments(nil, args) // TUI, one prompt, resume/fork
	return terminal
}
