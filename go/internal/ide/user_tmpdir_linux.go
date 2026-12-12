//go:build linux

package ide

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"regexp"
	"syscall"
)

// TMPDIR for workspace accounts (owner 2026-11-14): the node's /tmp is a small
// shared tmpfs; VS Code Remote and other tools download through TMPDIR, so a
// full /tmp broke buyers. Each account gets ~/.cache/tmp (0700) and a first
// line in ~/.bashrc exporting it. The line goes first because Debian's
// ~/.bashrc returns early for non-interactive shells, which is what sshd and
// VS Code Remote start. A ~/.bashrc that already sets TMPDIR is left alone.

const tmpdirLine = `export TMPDIR="$HOME/.cache/tmp"; mkdir -p -m 700 "$TMPDIR" 2>/dev/null # OpenWises: per-account temp folder` + "\n"

var userSetsTMPDIR = regexp.MustCompile(`(?m)^\s*(export\s+)?TMPDIR=`)

// EnsureUserTmpdir creates ~/.cache/tmp and prepends the TMPDIR line to
// ~/.bashrc. It reports whether ~/.bashrc changed.
func EnsureUserTmpdir(home ManagedHome) (bool, error) {
	fd, e := syscall.Open(home.Path, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if e != nil {
		return false, e
	}
	root := os.NewFile(uintptr(fd), "ide-home")
	defer root.Close()
	if info, e := root.Stat(); e != nil || !ownPasswordPrivate(info, home, true) {
		return false, ErrSettingsUnsafe
	}
	cache, e := provisionDir(root, []string{".cache"}, home)
	if e != nil {
		return false, e
	}
	tmp, e := provisionDir(cache, []string{"tmp"}, home)
	cache.Close()
	if e != nil {
		return false, e
	}
	if e = tmp.Chmod(0o700); e != nil {
		tmp.Close()
		return false, e
	}
	tmp.Close()
	cur, e := readOwnedFile(root, ".bashrc", home, 1<<20)
	switch {
	case e == nil && (bytes.Contains(cur, []byte("# OpenWises: per-account temp folder")) || userSetsTMPDIR.Match(cur)):
		return false, nil // already there, or the user's own TMPDIR: never touched
	case e != nil && !errors.Is(e, syscall.ENOENT):
		return false, e
	}
	body := append([]byte(tmpdirLine), cur...)
	var nonce [8]byte
	if _, e = rand.Read(nonce[:]); e != nil {
		return false, e
	}
	temp := ".openwises-bashrc-" + hex.EncodeToString(nonce[:])
	if e = writeAt(root, temp, body, home, 0o644); e != nil {
		syscall.Unlinkat(int(root.Fd()), temp)
		return false, e
	}
	if e = syscall.Renameat(int(root.Fd()), temp, int(root.Fd()), ".bashrc"); e != nil {
		syscall.Unlinkat(int(root.Fd()), temp)
		return false, e
	}
	return true, nil
}
