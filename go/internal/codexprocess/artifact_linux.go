//go:build linux

package codexprocess

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"debug/buildinfo"
	"encoding/hex"
	"io"
	"openwises/platform/internal/launchershas"
	"os"
	"strings"
	"syscall"
)

const MaxLauncherBytes = 4 * 1024 * 1024
const launcherMainPath = "openwises/platform/cmd/codex-scoped-launcher"
const legacyLauncherSHA = "0ccc6e19127542309f7d582f52cc0fe989645572eb65a96395730d83c47a6706"

type LauncherArtifact struct {
	data   []byte
	digest string
}

func (a LauncherArtifact) Size() int        { return len(a.data) }
func (a LauncherArtifact) SHA256() string   { return a.digest }
func (LauncherArtifact) String() string     { return "OpenWisesScopedLauncherArtifact" }
func (a LauncherArtifact) GoString() string { return a.String() }

// LoadLauncherArtifact consumes a trusted service build/update descriptor and
// its authoritative manifest pin, never a renderer path. Buildinfo must identify
// this project's actual Go entry; arbitrary shell/ELF claims are refused. This
// is artifact integrity, not account/ownership authority or a signed manifest.
func LoadLauncherArtifact(file *os.File, expectedSHA256 string) (LauncherArtifact, error) {
	if file == nil || len(expectedSHA256) != 64 {
		return LauncherArtifact{}, ErrBinary
	}
	var s syscall.Stat_t
	if syscall.Fstat(int(file.Fd()), &s) != nil || s.Mode&syscall.S_IFMT != syscall.S_IFREG || s.Nlink != 1 || s.Mode&0022 != 0 || (s.Uid != 0 && s.Uid != uint32(os.Geteuid())) || s.Size <= 0 || s.Size > MaxLauncherBytes {
		return LauncherArtifact{}, ErrBinary
	}
	info, e := buildinfo.Read(file)
	if e != nil || info.Path != launcherMainPath {
		return LauncherArtifact{}, ErrBinary
	}
	if _, e = file.Seek(0, io.SeekStart); e != nil {
		return LauncherArtifact{}, ErrBinary
	}
	data, e := io.ReadAll(io.LimitReader(file, MaxLauncherBytes+1))
	if e != nil || len(data) > MaxLauncherBytes {
		return LauncherArtifact{}, ErrBinary
	}
	d := sha256.Sum256(data)
	var after syscall.Stat_t
	if hex.EncodeToString(d[:]) != expectedSHA256 || syscall.Fstat(int(file.Fd()), &after) != nil || s.Dev != after.Dev || s.Ino != after.Ino || s.Size != after.Size || s.Mtim != after.Mtim || s.Ctim != after.Ctim {
		return LauncherArtifact{}, ErrBinary
	}
	return LauncherArtifact{data, expectedSHA256}, nil
}
func (a LauncherArtifact) matches(file *os.File) error {
	if a.Size() == 0 || a.Size() > MaxLauncherBytes {
		return ErrBinary
	}
	if _, e := file.Seek(0, io.SeekStart); e != nil {
		return ErrStorage
	}
	data, e := io.ReadAll(io.LimitReader(file, MaxLauncherBytes+1))
	if e != nil || len(data) != a.Size() {
		return ErrBinary
	}
	d := sha256.Sum256(data)
	if hex.EncodeToString(d[:]) != a.digest {
		return ErrBinary
	}
	_, e = file.Seek(0, io.SeekStart)
	if e != nil {
		return ErrStorage
	}
	return nil
}

type LauncherInstall struct {
	changed bool
	path    string
}

func (r LauncherInstall) Changed() bool        { return r.changed }
func (r LauncherInstall) RelativePath() string { return r.path }
func (LauncherInstall) String() string         { return "ScopedLauncherInstall(storage_metadata)" }
func (r LauncherInstall) GoString() string     { return r.String() }

// InstallScopedLauncher writes only the fixed compatibility entry as an ELF.
// The parent must hold its actual profile lock and establish write ownership.
// Optional expectedCurrentSHA is a real CAS preimage, not permission. Unknown
// existing launchers are preserved; legacy exact source or identical artifact
// can be replaced without that additional preimage. New directories may have
// been prepared on error; post-rename errors return Changed=true.
func (f *Factory) InstallScopedLauncher(ctx context.Context, id int64, artifact LauncherArtifact, expectedCurrentSHA ...string) (LauncherInstall, error) {
	if f == nil || !f.enabled {
		return LauncherInstall{}, ErrDisabled
	}
	if artifact.Size() == 0 || artifact.Size() > MaxLauncherBytes || len(expectedCurrentSHA) > 1 {
		return LauncherInstall{}, ErrBinary
	}
	name, e := f.account(ctx, id)
	if e != nil {
		return LauncherInstall{}, e
	}
	account, e := f.lookup(name)
	if e != nil || account.uid == 0 {
		return LauncherInstall{}, ErrIdentity
	}
	root, e := openHome(account.home, account.uid)
	if e != nil {
		return LauncherInstall{}, e
	}
	defer root.Close()
	if e = noPersonalAuth(root, account.uid); e != nil {
		return LauncherInstall{}, e
	}
	codex, e := openAt(root, []string{".codex"}, account.uid, true, true)
	if e != nil {
		return LauncherInstall{}, e
	}
	defer codex.Close()
	if e = syscall.Mkdirat(int(codex.Fd()), "openwises", 0700); e == nil {
		dir, e := syscall.Openat(int(codex.Fd()), "openwises", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		if e != nil {
			return LauncherInstall{}, ErrStorage
		}
		e = syscall.Fchown(dir, int(account.uid), int(account.gid))
		syscall.Close(dir)
		if e != nil {
			return LauncherInstall{}, ErrStorage
		}
	} else if e != syscall.EEXIST {
		return LauncherInstall{}, ErrStorage
	}
	parent, e := openAt(root, []string{".codex", "openwises"}, account.uid, true, true)
	if e != nil {
		return LauncherInstall{}, e
	}
	defer parent.Close()
	read := func() (string, bool, error) {
		fd, e := syscall.Openat(int(parent.Fd()), "launcher.py", syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
		if e == syscall.ENOENT {
			return "", false, nil
		}
		if e != nil {
			return "", false, ErrStorage
		}
		file := os.NewFile(uintptr(fd), "managed-launcher")
		defer file.Close()
		if _, e = checked(file, account.uid, false, true); e != nil {
			return "", false, e
		}
		data, e := io.ReadAll(io.LimitReader(file, MaxLauncherBytes+1))
		if e != nil || len(data) > MaxLauncherBytes {
			return "", false, ErrStorage
		}
		d := sha256.Sum256(data)
		return hex.EncodeToString(d[:]), true, nil
	}
	old, exists, e := read()
	if e != nil {
		return LauncherInstall{}, e
	}
	if len(expectedCurrentSHA) == 1 && ((exists && expectedCurrentSHA[0] != old) || (!exists && expectedCurrentSHA[0] != "")) {
		return LauncherInstall{}, ErrStorage
	}
	out := LauncherInstall{path: LauncherRelativePath}
	if exists && old == artifact.digest {
		return out, nil
	}
	if exists && old != legacyLauncherSHA && !launchershas.Shipped(old) && len(expectedCurrentSHA) == 0 {
		return LauncherInstall{}, ErrStorage
	}
	var nonce [16]byte
	if _, e = rand.Read(nonce[:]); e != nil {
		return LauncherInstall{}, ErrStorage
	}
	temp := ".openwises-launcher-" + hex.EncodeToString(nonce[:])
	fd, e := syscall.Openat(int(parent.Fd()), temp, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0700)
	if e != nil {
		return LauncherInstall{}, ErrStorage
	}
	defer syscall.Unlinkat(int(parent.Fd()), temp)
	file := os.NewFile(uintptr(fd), "new-scoped-launcher")
	defer file.Close()
	if e = file.Chown(int(account.uid), int(account.gid)); e != nil {
		return LauncherInstall{}, ErrStorage
	}
	if _, e = file.Write(artifact.data); e != nil {
		return LauncherInstall{}, ErrStorage
	}
	if e = file.Sync(); e != nil {
		return LauncherInstall{}, ErrStorage
	}
	fresh, e := f.account(ctx, id)
	if e != nil {
		return LauncherInstall{}, e
	}
	again, e := f.lookup(name)
	if e != nil || fresh != name || again != account {
		return LauncherInstall{}, ErrIdentity
	}
	current, currentExists, e := read()
	if e != nil || current != old || currentExists != exists {
		return LauncherInstall{}, ErrStorage
	}
	if e = ctx.Err(); e != nil {
		return LauncherInstall{}, e
	}
	if e = syscall.Renameat(int(parent.Fd()), temp, int(parent.Fd()), "launcher.py"); e != nil {
		return LauncherInstall{}, ErrStorage
	}
	out.changed = true
	if e = parent.Sync(); e != nil {
		return out, ErrStorage
	}
	check, e := openAt(root, strings.Split(LauncherRelativePath, "/"), account.uid, false, true)
	if e != nil {
		return out, e
	}
	defer check.Close()
	if e = artifact.matches(check); e != nil {
		return out, e
	}
	return out, nil
}
