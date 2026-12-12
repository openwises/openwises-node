package ideextensions

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

var (
	// ErrArtifactUnavailable: missing, unsafe, non-regular, over the ceiling,
	// untrusted directory or an I/O failure. Never carries paths or bytes.
	ErrArtifactUnavailable = errors.New("approved IDE extension artifact is unavailable")
	// ErrArtifactUnverified: the opened bytes do not have the approved digest.
	ErrArtifactUnverified = errors.New("approved IDE extension artifact is not verified")
)

// MaxVSIXBytes is the declared staging ceiling.
const MaxVSIXBytes = 512 << 20

// ApprovedCodexVSIXName is the source's fixed cache basename.
const ApprovedCodexVSIXName = "openai.chatgpt-" + ApprovedExtensionVersion + "-linux-x64.vsix"

// StagedVSIX is an opaque private copy whose bytes were hashed from the same
// single opened handle they were copied from. It confers no cache origin,
// installation, target-user authority or current pin/version proof.
type StagedVSIX struct {
	dir, path string
}

func (StagedVSIX) String() string     { return "StagedVSIX(private,redacted)" }
func (s StagedVSIX) GoString() string { return s.String() }

// Path is the private staged file (mode 0400 inside a 0700 directory).
func (s *StagedVSIX) Path() string { return s.path }

// ErrStageCleanup reports that this stage could not be fully removed. It
// carries no path; the failed owned entries are retained for a later retry.
var ErrStageCleanup = errors.New("private VSIX stage cleanup is incomplete")

// Remove deletes only this stage's own file and then its own directory with
// non-recursive removes. An entry is forgotten only after it was removed or
// is confirmed absent; on failure the remaining owned entries are kept so a
// later Remove can retry, and foreign files are never touched (Q41.c.R1).
func (s *StagedVSIX) Remove() error {
	if s == nil {
		return nil
	}
	failed := false
	if s.path != "" {
		if removeIfExists(s.path) == nil {
			s.path = ""
		} else {
			failed = true
		}
	}
	if s.dir != "" && s.path == "" {
		if removeIfExists(s.dir) == nil {
			s.dir = ""
		} else {
			failed = true
		}
	}
	if failed {
		return ErrStageCleanup
	}
	return nil
}

func removeIfExists(p string) error {
	if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// StageApprovedCodexVSIX stages the fixed approved Codex VSIX from the trusted
// cache directory into a private stage under the trusted scratch directory.
// The fixed route has no digest or name override.
func StageApprovedCodexVSIX(cacheDir, scratchDir string) (*StagedVSIX, error) {
	return stageVSIX(cacheDir, scratchDir, ApprovedCodexVSIXName, ApprovedVSIXSHA256, MaxVSIXBytes, nil)
}

// StageApprovedCodexVSIXByMove stages the approved Codex VSIX by MOVING the
// file out of cacheDir instead of copying it (the root jobs already made a
// private root-owned copy there; a second ~370 MB copy filled /run). The
// source must be a regular file owned by the euid, no group/other write, a
// single link, on the same filesystem as scratchDir. Its digest is checked
// from the opened handle before the rename, and the renamed name must still
// be that handle's inode. The cache name is gone afterwards.
func StageApprovedCodexVSIXByMove(cacheDir, scratchDir string) (_ *StagedVSIX, err error) {
	name, digest, max := ApprovedCodexVSIXName, ApprovedVSIXSHA256, int64(MaxVSIXBytes)
	if !trustedDir(cacheDir) || !trustedDir(scratchDir) {
		return nil, ErrArtifactUnavailable
	}
	src := filepath.Join(cacheDir, name)
	if realpathNonStrict(src, 0) != src {
		return nil, ErrArtifactUnavailable
	}
	in, err := os.OpenFile(src, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, ErrArtifactUnavailable
	}
	defer in.Close()
	fi, err := in.Stat()
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > max {
		return nil, ErrArtifactUnavailable
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) != os.Geteuid() || st.Nlink != 1 || st.Mode&0o022 != 0 {
		return nil, ErrArtifactUnavailable
	}
	h := sha256.New()
	n, copyErr := io.Copy(h, io.LimitReader(in, max+1))
	if after, e := in.Stat(); copyErr != nil || e != nil || n != fi.Size() || after.Size() != fi.Size() || after.ModTime() != fi.ModTime() {
		return nil, ErrArtifactUnavailable
	}
	if hex.EncodeToString(h.Sum(nil)) != digest {
		return nil, ErrArtifactUnverified
	}
	dir, err := os.MkdirTemp(scratchDir, "openwises-approved-codex-")
	if err != nil {
		return nil, ErrArtifactUnavailable
	}
	stage := &StagedVSIX{dir: dir, path: filepath.Join(dir, name)}
	defer func() {
		if err != nil {
			_ = stage.Remove()
		}
	}()
	if err := os.Chmod(dir, 0o700); err != nil {
		return nil, ErrArtifactUnavailable
	}
	if err := os.Rename(src, stage.path); err != nil {
		return nil, ErrArtifactUnavailable
	}
	moved, err := os.Lstat(stage.path)
	if err != nil || !os.SameFile(fi, moved) {
		return nil, ErrArtifactUnavailable
	}
	if err := os.Chmod(stage.path, 0o400); err != nil {
		return nil, ErrArtifactUnavailable
	}
	return stage, nil
}

// trustedDir: absolute existing directory owned by the current euid with no
// group/world write bits (the declared parent-directory trust assumption).
func trustedDir(p string) bool {
	if !filepath.IsAbs(p) {
		return false
	}
	fi, err := os.Lstat(p)
	if err != nil || !fi.IsDir() {
		return false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == os.Geteuid() && fi.Mode().Perm()&0o022 == 0
}

// stageVSIX is the unexported seam (tests supply a synthetic digest/ceiling
// and an afterOpen hook). Bytes are hashed and written from one handle.
func stageVSIX(cacheDir, scratchDir, name, digest string, max int64, afterOpen func()) (_ *StagedVSIX, err error) {
	if !trustedDir(cacheDir) || !trustedDir(scratchDir) || name == "" || filepath.Base(name) != name {
		return nil, ErrArtifactUnavailable
	}
	src := filepath.Join(cacheDir, name)
	if realpathNonStrict(src, 0) != src {
		return nil, ErrArtifactUnavailable
	}
	in, err := os.OpenFile(src, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, ErrArtifactUnavailable
	}
	defer in.Close()
	fi, err := in.Stat()
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > max {
		return nil, ErrArtifactUnavailable
	}
	if afterOpen != nil {
		afterOpen()
	}
	dir, err := os.MkdirTemp(scratchDir, "openwises-approved-codex-")
	if err != nil {
		return nil, ErrArtifactUnavailable
	}
	stage := &StagedVSIX{dir: dir, path: filepath.Join(dir, name)}
	defer func() {
		if err != nil {
			_ = stage.Remove() // only our own stage
		}
	}()
	if err := os.Chmod(dir, 0o700); err != nil {
		return nil, ErrArtifactUnavailable
	}
	out, err := os.OpenFile(stage.path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, ErrArtifactUnavailable
	}
	h := sha256.New()
	n, copyErr := io.Copy(io.MultiWriter(out, h), io.LimitReader(in, max+1))
	syncErr := out.Sync()
	closeErr := out.Close()
	if copyErr != nil || syncErr != nil || closeErr != nil || n != fi.Size() || n > max {
		return nil, ErrArtifactUnavailable
	}
	if after, err := in.Stat(); err != nil || after.Size() != fi.Size() {
		return nil, ErrArtifactUnavailable // the opened file changed size while copying
	}
	if hex.EncodeToString(h.Sum(nil)) != digest {
		return nil, ErrArtifactUnverified
	}
	if err := os.Chmod(stage.path, 0o400); err != nil {
		return nil, ErrArtifactUnavailable
	}
	return stage, nil
}
