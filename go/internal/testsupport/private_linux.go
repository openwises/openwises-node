//go:build linux

// Package testsupport contains isolated fixtures, never runtime authority.
package testsupport

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// NewPrivateTemp creates only a test-owned directory under protected ancestors.
// Production storage correctly refuses /tmp's writable ancestor; tests must
// supply a compatible real fixture instead of weakening that guard.
func NewPrivateTemp(t testing.TB) string {
	t.Helper()
	home, _ := os.UserHomeDir()
	cwd, _ := os.Getwd()
	for _, candidate := range []string{home, cwd} {
		parent, e := filepath.EvalSymlinks(candidate)
		if e != nil || !filepath.IsAbs(parent) || !protectedParent(parent) {
			continue
		}
		dir, e := os.MkdirTemp(parent, ".openwises-test-")
		if e != nil {
			continue
		}
		if e = os.Chmod(dir, 0700); e != nil {
			os.Remove(dir)
			continue
		}
		t.Cleanup(func() {
			if e := os.RemoveAll(dir); e != nil {
				t.Errorf("private fixture cleanup: %v", e)
			}
		})
		return dir
	}
	t.Skip("host has no writable current-user fixture root with protected ancestors; production storage guard retained")
	return ""
}
func protectedParent(path string) bool {
	uid := os.Geteuid()
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	current := "/"
	for _, part := range append([]string{""}, parts...) {
		if part != "" {
			current = filepath.Join(current, part)
		}
		i, e := os.Lstat(current)
		if e != nil || !i.IsDir() || i.Mode()&os.ModeSymlink != 0 || i.Mode().Perm()&0022 != 0 {
			return false
		}
		s, ok := i.Sys().(*syscall.Stat_t)
		if !ok || (int(s.Uid) != 0 && int(s.Uid) != uid) {
			return false
		}
	}
	return true
}
