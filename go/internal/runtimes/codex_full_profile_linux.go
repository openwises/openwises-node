//go:build linux

package runtimes

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"openwises/platform/internal/codexnative"
	"openwises/platform/internal/codexprocess"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
)

// PreflightManagedCodexProfile is read-only and takes no owner credential.
// Existing trusted assembly should run it before decrypting the own key.
// It verifies actual private files/service-sealed ownership and the proposed
// gateway/model plan. It does not start a CLI, decrypt or create locks/files.
func PreflightManagedCodexProfile(req CodexNativeConfigRequest) error {
	if req.Codec == nil {
		return ErrCodexNativeBinding
	}
	state, e := req.Codec.InspectFiles(req.Context)
	if e != nil {
		return e
	}
	_, e = codexPlan(req, state)
	return e
}
func checkedCodexIdentity(req CodexNativeConfigRequest, id int64, c *codexnative.Client, i codexprocess.Identity) error {
	if c == nil || i.AccountID() != id || i.SystemUser() != req.Context.Sysuser || i.Home() != req.Context.Home || int(i.UID()) != req.Context.UID || int(i.GID()) != req.Context.GID || i.BinaryDevice() == 0 || i.BinaryInode() == 0 {
		if c != nil {
			c.Close()
		}
		return ErrCodexNativeBinding
	}
	return nil
}
func codexManagedAccountID(req CodexManagedProfileRequest) (int64, error) {
	id, e := strconv.ParseInt(req.Configuration.Context.OwnerID, 10, 64)
	if e != nil || id <= 0 || req.Configuration.Factory == nil || req.Configuration.Codec == nil || !validCodexOwnKey(req.OwnKey) {
		return 0, ErrCodexNativeBinding
	}
	return id, nil
}

// Acquire a real initialized checked-native client; no public callback or
// synthetic launcher fallback is available to service assembly.
func codexPlainClient(ctx context.Context, req CodexNativeConfigRequest, id int64) (*codexnative.Client, error) {
	c, i, e := req.Factory.StartClient(ctx, id)
	if e != nil {
		return nil, e
	}
	if e = checkedCodexIdentity(req, id, c, i); e != nil {
		return nil, e
	}
	return c, nil
}

// ApplyManagedCodexProfile is the concrete service assembly: only a loaded
// real project Go artifact and checked Factory can reach scoped native proof
// and seal adoption. Credentials/model facts are supplied by existing trusted
// server assembly, never renderer JSON. Run Preflight before own-key decrypt.
// Known failures can leave ChangedPaths; unknown outcomes prohibit blind replay.
// This is not a multi-file atomic/rollback or model-inference guarantee.
func ApplyManagedCodexProfile(ctx context.Context, req CodexManagedProfileRequest) (NativeConfigWrite, error) {
	id, e := codexManagedAccountID(req)
	if e != nil {
		return NativeConfigWrite{}, e
	}
	if req.Artifact.Size() <= 0 || req.Artifact.Size() > codexprocess.MaxLauncherBytes {
		return NativeConfigWrite{}, codexprocess.ErrBinary
	}
	plain := func(ctx context.Context) (*codexnative.Client, error) {
		return codexPlainClient(ctx, req.Configuration, id)
	}
	scoped := func(ctx context.Context) (*codexnative.Client, error) {
		c, i, e := req.Configuration.Factory.StartScopedClient(ctx, id, req.Artifact)
		if e != nil {
			return nil, e
		}
		if e = checkedCodexIdentity(req.Configuration, id, c, i); e != nil {
			return nil, e
		}
		return c, nil
	}
	install := func(ctx context.Context, files *codexLockedFiles) (string, bool, error) {
		old, exists, e := codexLauncherPreimage(files)
		if e != nil {
			return "", false, e
		}
		preimage := []string{}
		if exists {
			preimage = append(preimage, old)
		}
		// Preimage is actual current code-file CAS data, not authorization. The
		// core already established old service-sealed ownership under both locks.
		installed, e := req.Configuration.Factory.InstallScopedLauncher(ctx, id, req.Artifact, preimage...)
		if e != nil {
			return "", installed.Changed(), e
		}
		if installed.RelativePath() != LegacyCodexLauncherPath || installed.RelativePath() != codexprocess.LauncherRelativePath {
			return "", installed.Changed(), ErrCodexNativeBinding
		}
		return filepath.Join(req.Configuration.Context.Home, installed.RelativePath()), installed.Changed(), nil
	}
	return applyCodexNativeAndComplete(ctx, req.Configuration, plain, codexManagedCompletion(ctx, req, scoped, install))
}

// This hashes only the fixed private launcher code file for the installer's
// CAS. No caller supplies a hash, no key fingerprints enter metadata/logs.
func codexLauncherPreimage(files *codexLockedFiles) (string, bool, error) {
	parent, e := files.root.OpenRoot(".")
	if e != nil {
		return "", false, e
	}
	defer func() { parent.Close() }()
	for _, name := range []string{".codex", "openwises"} {
		i, e := parent.Lstat(name)
		if e != nil || !private(i, files.context.UID, files.context.GID, true) {
			return "", false, ErrSettingsOwnership
		}
		next, e := parent.OpenRoot(name)
		if e != nil {
			return "", false, e
		}
		parent.Close()
		parent = next
		j, e := parent.Stat(".")
		if e != nil || !os.SameFile(i, j) || !private(j, files.context.UID, files.context.GID, true) {
			return "", false, ErrSettingsOwnership
		}
	}
	file, e := parent.OpenFile("launcher.py", os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if os.IsNotExist(e) {
		return "", false, nil
	}
	if e != nil {
		return "", false, e
	}
	defer file.Close()
	before, e := file.Stat()
	if e != nil || !private(before, files.context.UID, files.context.GID, false) || before.Size() > codexprocess.MaxLauncherBytes {
		return "", false, ErrSettingsOwnership
	}
	hash := sha256.New()
	n, e := io.Copy(hash, io.LimitReader(file, codexprocess.MaxLauncherBytes+1))
	if e != nil || n > codexprocess.MaxLauncherBytes {
		return "", false, ErrSettingsSize
	}
	after, e := file.Stat()
	if e != nil || after.Size() != before.Size() || after.ModTime() != before.ModTime() {
		return "", false, ErrSettingsConflict
	}
	return hex.EncodeToString(hash.Sum(nil)), true, nil
}
