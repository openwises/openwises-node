//go:build unix

package agent

import (
	"os"
	"syscall"
)

// chownLikeDir gives path the owner of dir when running as root, so
// the instance web (the directory's owner) can read agent files.
func chownLikeDir(path, dir string) error {
	if os.Geteuid() != 0 {
		return nil
	}
	st, err := os.Stat(dir)
	if err != nil {
		return err
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return nil
	}
	return os.Chown(path, int(sys.Uid), int(sys.Gid))
}
