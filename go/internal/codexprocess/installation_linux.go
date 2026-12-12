//go:build linux

package codexprocess

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"openwises/platform/internal/sharedws"
	"os"
	"syscall"
)

func osLstat(p string) (os.FileInfo, error) { return os.Lstat(p) }
func isMissing(e error) bool                { return errors.Is(e, os.ErrNotExist) }

func checked(file *os.File, uid uint32, dir, private bool) (*syscall.Stat_t, error) {
	var s syscall.Stat_t
	if syscall.Fstat(int(file.Fd()), &s) != nil {
		return nil, ErrStorage
	}
	mask := uint32(0022)
	if private {
		mask = 0077
	}
	if s.Uid != uid || s.Mode&mask != 0 || (dir && s.Mode&syscall.S_IFMT != syscall.S_IFDIR) || (!dir && (s.Mode&syscall.S_IFMT != syscall.S_IFREG || s.Nlink != 1)) {
		return nil, ErrStorage
	}
	return &s, nil
}
func openHome(home string, uid uint32) (*os.File, error) {
	fd, e := syscall.Open(home, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if e != nil {
		return nil, ErrStorage
	}
	f := os.NewFile(uintptr(fd), "managed-home")
	if _, e = checked(f, uid, true, true); e != nil {
		f.Close()
		return nil, e
	}
	return f, nil
}
func openAt(root *os.File, parts []string, uid uint32, directory, private bool) (*os.File, error) {
	parent, e := syscall.Dup(int(root.Fd()))
	if e != nil {
		return nil, ErrStorage
	}
	current := os.NewFile(uintptr(parent), "managed-dir")
	for i, name := range parts {
		last := i == len(parts)-1
		dir := !last || directory
		flags := syscall.O_RDONLY | syscall.O_NOFOLLOW | syscall.O_NONBLOCK | syscall.O_CLOEXEC
		if dir {
			flags |= syscall.O_DIRECTORY
		}
		fd, e := syscall.Openat(int(current.Fd()), name, flags, 0)
		current.Close()
		if e != nil {
			return nil, ErrStorage
		}
		current = os.NewFile(uintptr(fd), "managed-component")
		if _, e = checked(current, uid, dir, last && private); e != nil {
			current.Close()
			return nil, e
		}
	}
	return current, nil
}
func sameObject(a, b *os.File) bool {
	var x, y syscall.Stat_t
	return syscall.Fstat(int(a.Fd()), &x) == nil && syscall.Fstat(int(b.Fd()), &y) == nil && x.Dev == y.Dev && x.Ino == y.Ino
}
func readMetadata(root *os.File, parts []string, uid uint32, out any) error {
	f, e := openAt(root, parts, uid, false, false)
	if e != nil {
		return e
	}
	defer f.Close()
	s, e := f.Stat()
	if e != nil || s.Size() > 1024*1024 {
		return ErrStorage
	}
	raw, e := io.ReadAll(io.LimitReader(f, 1024*1024+1))
	if e != nil || len(raw) > 1024*1024 || json.Unmarshal(raw, out) != nil {
		return ErrStorage
	}
	return nil
}
func approvedBinary(ctx context.Context, root *os.File, uid uint32, digest string) (*os.File, uint64, uint64, error) {
	base := []string{".local", "share", "code-server", "extensions"}
	var rows []struct {
		Identifier struct {
			ID string `json:"id"`
		} `json:"identifier"`
		Version, RelativeLocation string
		Metadata                  struct{ Pinned bool }
	}
	if e := readMetadata(root, append(append([]string{}, base...), "extensions.json"), uid, &rows); e != nil {
		return nil, 0, 0, e
	}
	relative := ""
	matches := 0
	for _, row := range rows {
		if equalFoldASCII(row.Identifier.ID, "openai.chatgpt") {
			matches++
			if row.Version != ExtensionVersion || !row.Metadata.Pinned || (row.RelativeLocation != "openai.chatgpt-"+ExtensionVersion && row.RelativeLocation != "openai.chatgpt-"+ExtensionVersion+"-linux-x64") {
				return nil, 0, 0, ErrBinary
			}
			relative = row.RelativeLocation
		}
	}
	if matches != 1 {
		return nil, 0, 0, ErrBinary
	}
	var pkg struct{ Publisher, Name, Version string }
	if e := readMetadata(root, append(append([]string{}, base...), relative, "package.json"), uid, &pkg); e != nil {
		return nil, 0, 0, e
	}
	if !equalFoldASCII(pkg.Publisher, "openai") || pkg.Name != "chatgpt" || pkg.Version != ExtensionVersion {
		return nil, 0, 0, ErrBinary
	}
	file, e := openAt(root, append(append([]string{}, base...), relative, "bin", "linux-x86_64", "codex"), uid, false, false)
	if e != nil {
		return nil, 0, 0, e
	}
	reject := func() (*os.File, uint64, uint64, error) { file.Close(); return nil, 0, 0, ErrBinary }
	before, e := checked(file, uid, false, false)
	if e != nil || before.Mode&0100 == 0 || before.Mode&06000 != 0 || before.Size <= 0 || before.Size > 512*1024*1024 {
		return reject()
	}
	h := sha256.New()
	buffer := make([]byte, 65536)
	for {
		if ctx.Err() != nil {
			file.Close()
			return nil, 0, 0, ctx.Err()
		}
		n, e := file.Read(buffer)
		if n > 0 {
			h.Write(buffer[:n])
		}
		if e == io.EOF {
			break
		}
		if e != nil {
			return reject()
		}
	}
	after, e := checked(file, uid, false, false)
	if e != nil || hex.EncodeToString(h.Sum(nil)) != digest || before.Dev != after.Dev || before.Ino != after.Ino || before.Size != after.Size || before.Mtim != after.Mtim || before.Ctim != after.Ctim {
		return reject()
	}
	if _, e = file.Seek(0, io.SeekStart); e != nil {
		return reject()
	}
	return file, uint64(after.Dev), after.Ino, nil
}
func equalFoldASCII(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		x := a[i]
		if x >= 'A' && x <= 'Z' {
			x += 'a' - 'A'
		}
		if x != b[i] {
			return false
		}
	}
	return true
}

// openWorkspace opens ~/workspace: the seat's own private directory, or the
// account directory bind-mounted there (one workspace per buyer account per
// node, sharedws.WorkspaceOK: root, 2770, owa_ group with uid a member).
func openWorkspace(root *os.File, uid uint32) (*os.File, error) {
	if f, e := openAt(root, []string{"workspace"}, uid, true, false); e == nil {
		return f, nil
	}
	fd, e := syscall.Openat(int(root.Fd()), "workspace", syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC|syscall.O_DIRECTORY, 0)
	if e != nil {
		return nil, ErrStorage
	}
	f := os.NewFile(uintptr(fd), "managed-shared-workspace")
	var s syscall.Stat_t
	if syscall.Fstat(fd, &s) != nil || !sharedws.WorkspaceOK(&s, uid) {
		f.Close()
		return nil, ErrStorage
	}
	return f, nil
}
