//go:build unix

package nodeconfig

import (
	"os"
	"syscall"
)

// chownToDirOwner gives a file created by root (operator one-shot) to the
// owner of its directory, so the service account can still read it.
func chownToDirOwner(name, dir string) error {
	if os.Geteuid() != 0 {
		return nil
	}
	di, err := os.Stat(dir)
	if err != nil {
		return nil
	}
	if st, ok := di.Sys().(*syscall.Stat_t); ok && st.Uid != 0 {
		return os.Chown(name, int(st.Uid), int(st.Gid))
	}
	return nil
}
