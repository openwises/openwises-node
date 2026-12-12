//go:build linux

// Package wsfiles reads and writes files inside one buyer's ~/workspace.
//
// Every path is resolved with openat2(RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS|
// RESOLVE_NO_MAGICLINKS|RESOLVE_NO_XDEV) against an already opened
// workspace directory, so "..", absolute paths and symbolic links can never
// leave it. The caller (cmd/ide-workspace-files-job) has already dropped to
// the buyer's own uid, so the kernel also refuses other users' files.
package wsfiles

import (
	"archive/zip"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"sort"
	"strings"
	"unicode/utf8"

	"golang.org/x/sys/unix"
)

// MaxUpload is the per-file upload limit shown to buyers ("100 MB").
const MaxUpload = 100 << 20

// MaxZip stops a folder download once this many bytes were read.
const MaxZip = 2 << 30

// MaxEntries limits one folder listing.
const MaxEntries = 5000

var (
	ErrBadPath  = errors.New("bad path")
	ErrNotFound = errors.New("not found")
	ErrTooLarge = errors.New("too large")
)

const resolve = unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_NO_XDEV

// Clean turns a slash path relative to the workspace into a canonical
// relative path ("" = the workspace itself). It refuses absolute paths,
// "..", NUL/control characters, backslashes and invalid UTF-8.
func Clean(p string) (string, error) {
	if len(p) > 4096 || !utf8.ValidString(p) || strings.ContainsAny(p, "\\") {
		return "", ErrBadPath
	}
	for _, r := range p {
		if r < 32 || r == 127 {
			return "", ErrBadPath
		}
	}
	if strings.HasPrefix(p, "/") {
		return "", ErrBadPath
	}
	var out []string
	for _, part := range strings.Split(p, "/") {
		switch part {
		case "", ".":
			continue
		case "..":
			return "", ErrBadPath
		}
		if len(part) > 255 {
			return "", ErrBadPath
		}
		out = append(out, part)
	}
	return strings.Join(out, "/"), nil
}

// ValidName is a single new file name (upload target).
func ValidName(n string) bool {
	c, err := Clean(n)
	return err == nil && c != "" && !strings.Contains(c, "/") && c == n
}

func open(root *os.File, rel string, flags uint64, mode uint64) (*os.File, error) {
	rel, err := Clean(rel)
	if err != nil {
		return nil, err
	}
	if rel == "" {
		rel = "."
	}
	fd, err := unix.Openat2(int(root.Fd()), rel, &unix.OpenHow{Flags: flags | unix.O_CLOEXEC | unix.O_NOFOLLOW, Mode: mode, Resolve: resolve})
	if err != nil {
		if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ENOTDIR) {
			return nil, ErrNotFound
		}
		if errors.Is(err, unix.EXDEV) || errors.Is(err, unix.ELOOP) {
			return nil, ErrBadPath
		}
		return nil, err
	}
	return os.NewFile(uintptr(fd), rel), nil
}

// Entry is one listed item.
type Entry struct {
	Name  string `json:"name"`
	Dir   bool   `json:"dir"`
	Size  int64  `json:"size"`
	MTime int64  `json:"mtime"`
}

// List returns the folder's files and folders (folders first, then by
// name). Symbolic links and special files are left out.
func List(root *os.File, rel string) ([]Entry, error) {
	d, err := open(root, rel, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return nil, err
	}
	defer d.Close()
	infos, err := d.Readdir(MaxEntries)
	if err != nil && err != io.EOF {
		return nil, err
	}
	out := []Entry{}
	for _, fi := range infos {
		m := fi.Mode()
		if !m.IsDir() && !m.IsRegular() {
			continue
		}
		out = append(out, Entry{Name: fi.Name(), Dir: m.IsDir(), Size: fi.Size(), MTime: fi.ModTime().Unix()})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Dir != out[j].Dir {
			return out[i].Dir
		}
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	return out, nil
}

// Save writes r into folder dir under name. An existing file is kept: the
// new one becomes "name (1).ext", "name (2).ext" … It returns the saved
// name. More than max bytes is ErrTooLarge and leaves nothing behind.
func Save(root *os.File, dir, name string, r io.Reader, max int64) (string, error) {
	if !ValidName(name) {
		return "", ErrBadPath
	}
	d, err := open(root, dir, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return "", err
	}
	defer d.Close()
	ext := path.Ext(name)
	base := strings.TrimSuffix(name, ext)
	if base == "" {
		base, ext = name, ""
	}
	var f *os.File
	final := name
	for i := 0; ; i++ {
		if i > 0 {
			final = fmt.Sprintf("%s (%d)%s", base, i, ext)
		}
		f, err = open(d, final, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL, 0644)
		if err == nil {
			break
		}
		if !errors.Is(err, unix.EEXIST) || i >= 999 {
			return "", err
		}
	}
	n, err := io.Copy(f, io.LimitReader(r, max+1))
	if err == nil && n > max {
		err = ErrTooLarge
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = unix.Unlinkat(int(d.Fd()), final, 0)
		return "", err
	}
	return final, nil
}

// Kind of a path: "file", "dir" or ErrNotFound.
func Kind(root *os.File, rel string) (string, int64, error) {
	f, err := open(root, rel, unix.O_RDONLY|unix.O_PATH, 0)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return "", 0, err
	}
	switch {
	case fi.IsDir():
		return "dir", 0, nil
	case fi.Mode().IsRegular():
		return "file", fi.Size(), nil
	}
	return "", 0, ErrNotFound
}

// Copy streams one regular file to w.
func Copy(root *os.File, rel string, w io.Writer) error {
	f, err := open(root, rel, unix.O_RDONLY, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		return ErrNotFound
	}
	_, err = io.Copy(w, f)
	return err
}

// Zip writes folder rel (recursively, symbolic links left out) as a zip
// archive to w. It stops with ErrTooLarge after MaxZip bytes of content.
func Zip(root *os.File, rel string, w io.Writer) error {
	return zipLimit(root, rel, w, MaxZip)
}

func zipLimit(root *os.File, rel string, w io.Writer, limit int64) error {
	rel, err := Clean(rel)
	if err != nil {
		return err
	}
	d, err := open(root, rel, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return err
	}
	defer d.Close()
	zw := zip.NewWriter(w)
	var total int64
	var walk func(dir *os.File, prefix string) error
	walk = func(dir *os.File, prefix string) error {
		infos, err := dir.Readdir(-1)
		if err != nil && err != io.EOF {
			return err
		}
		sort.Slice(infos, func(i, j int) bool { return infos[i].Name() < infos[j].Name() })
		for _, fi := range infos {
			name := prefix + fi.Name()
			switch {
			case fi.IsDir():
				sub, err := open(dir, fi.Name(), unix.O_RDONLY|unix.O_DIRECTORY, 0)
				if err != nil {
					continue
				}
				if _, err = zw.CreateHeader(&zip.FileHeader{Name: name + "/", Modified: fi.ModTime(), Method: zip.Store}); err == nil {
					err = walk(sub, name+"/")
				}
				sub.Close()
				if err != nil {
					return err
				}
			case fi.Mode().IsRegular():
				f, err := open(dir, fi.Name(), unix.O_RDONLY, 0)
				if err != nil {
					continue
				}
				hw, err := zw.CreateHeader(&zip.FileHeader{Name: name, Modified: fi.ModTime(), Method: zip.Deflate})
				if err == nil {
					var n int64
					n, err = io.Copy(hw, io.LimitReader(f, limit-total+1))
					total += n
					if err == nil && total > limit {
						err = ErrTooLarge
					}
				}
				f.Close()
				if err != nil {
					return err
				}
			}
		}
		return nil
	}
	if err := walk(d, ""); err != nil {
		return err
	}
	return zw.Close()
}

// ZipName is the download name for folder rel ("workspace.zip" for the root).
func ZipName(rel string) string {
	b := path.Base("/" + rel)
	if b == "/" || b == "." || b == "" {
		b = "workspace"
	}
	return b + ".zip"
}
