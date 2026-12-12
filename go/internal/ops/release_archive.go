package ops

import (
	"archive/tar"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"

	"golang.org/x/text/cases"
)

// Port of platform/app/release_archive.py: one code-only release archive
// policy (validate_members) and the manual extraction the update path uses
// (safe_extract). No tar ownership, links or special files are honoured.

const (
	ReleaseMaxEntries       = 20000
	ReleaseMaxExpandedBytes = 256 * 1024 * 1024
)

// ErrUnsafeRelease is release_archive's ValueError ("Unsafe or runtime
// release entry", the size limits, a symlinked staging path ...).
var ErrUnsafeRelease = errors.New("unsafe or runtime release entry")

var releaseRuntimeParts = map[string]bool{"venv": true, ".venv": true, "__pycache__": true, "data": true, "config": true}
var releaseSecretSuffix = map[string]bool{".db": true, ".pem": true, ".key": true}
var caseFold = cases.Fold()

// purePosixParts mirrors PurePosixPath(name).parts / as_posix() for the
// relative names a release uses: empty and "." components are dropped.
func purePosixParts(name string) (parts []string, absolute bool) {
	absolute = strings.HasPrefix(name, "/")
	for _, p := range strings.Split(name, "/") {
		if p == "" || p == "." {
			continue
		}
		parts = append(parts, p)
	}
	return parts, absolute
}

// pathSuffix mirrors PurePath.suffix.
func pathSuffix(name string) string {
	i := strings.LastIndex(name, ".")
	if i <= 0 || i == len(name)-1 {
		return ""
	}
	return name[i:]
}

func tarIsFile(h *tar.Header) bool {
	switch h.Typeflag {
	case tar.TypeReg, tar.TypeRegA, tar.TypeCont, tar.TypeGNUSparse:
		return true
	}
	return false
}

func tarIsDir(h *tar.Header) bool { return h.Typeflag == tar.TypeDir }

// ValidateReleaseMembers mirrors release_archive.validate_members over the
// headers of one archive; it returns the expanded size of the files.
func ValidateReleaseMembers(headers []*tar.Header, requireWeb bool) (int64, error) {
	seen := map[string]bool{}
	names := map[string]bool{}
	var total int64
	for index, h := range headers {
		name := h.Name
		normalized := strings.TrimRight(name, "/")
		parts, absolute := purePosixParts(name)
		asPosix := strings.Join(parts, "/")
		if absolute {
			asPosix = "/" + asPosix
		}
		base := ""
		if len(parts) > 0 {
			base = parts[len(parts)-1]
		}
		bad := index >= ReleaseMaxEntries || normalized == "" || absolute || normalized != asPosix ||
			strings.ContainsRune(normalized, '\\') || strings.ContainsAny(normalized, "\x00\r\n") ||
			len(parts) == 0 || parts[0] != "platform" || base == ".env" || releaseSecretSuffix[pathSuffix(base)] ||
			!(tarIsFile(h) || tarIsDir(h)) || h.Mode&0o6000 != 0 || seen[caseFold.String(normalized)]
		for _, p := range parts {
			if p == ".." || releaseRuntimeParts[p] {
				bad = true
			}
		}
		if bad {
			return 0, ErrUnsafeRelease
		}
		seen[caseFold.String(normalized)] = true
		names[normalized] = true
		if tarIsFile(h) {
			total += h.Size
			if h.Size < 0 || total > ReleaseMaxExpandedBytes {
				return 0, fmt.Errorf("%w: expanded release limit", ErrUnsafeRelease)
			}
		}
	}
	if requireWeb && !names["platform/app/web.py"] {
		return 0, fmt.Errorf("%w: release lacks platform/app/web.py", ErrUnsafeRelease)
	}
	return total, nil
}

func readTarHeaders(open func() (io.ReadCloser, error)) ([]*tar.Header, error) {
	rc, err := open()
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	tr := tar.NewReader(rc)
	var out []*tar.Header
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return out, nil
		}
		if err != nil {
			return nil, err
		}
		out = append(out, h)
		if len(out) > ReleaseMaxEntries {
			return out, nil // validate_members rejects the index
		}
	}
}

// OpenGzipFile opens a .tar.gz for reading (tarfile.open(path, "r:gz")).
func OpenGzipFile(p string) func() (io.ReadCloser, error) {
	return func() (io.ReadCloser, error) {
		f, err := os.Open(p)
		if err != nil {
			return nil, err
		}
		gz, err := gzip.NewReader(f)
		if err != nil {
			f.Close()
			return nil, err
		}
		return struct {
			io.Reader
			io.Closer
		}{gz, closers{gz, f}}, nil
	}
}

type closers []io.Closer

func (c closers) Close() error {
	var first error
	for _, x := range c {
		if err := x.Close(); err != nil && first == nil {
			first = err
		}
	}
	return first
}

func isSymlink(p string) bool {
	fi, err := os.Lstat(p)
	return err == nil && fi.Mode()&os.ModeSymlink != 0
}

// SafeExtractRelease mirrors release_archive.safe_extract: destination must
// be an existing regular directory; every member is validated first, then
// directories are created 0755 and files written O_EXCL|O_NOFOLLOW with
// 0755/0644 and an exact size check. open is called once per pass.
func SafeExtractRelease(open func() (io.ReadCloser, error), destination string) error {
	if isSymlink(destination) {
		return fmt.Errorf("%w: existing regular staging directory required", ErrUnsafeRelease)
	}
	if fi, err := os.Stat(destination); err != nil || !fi.IsDir() {
		return fmt.Errorf("%w: existing regular staging directory required", ErrUnsafeRelease)
	}
	headers, err := readTarHeaders(open)
	if err != nil {
		return err
	}
	if _, err := ValidateReleaseMembers(headers, false); err != nil {
		return err
	}
	rc, err := open()
	if err != nil {
		return err
	}
	defer rc.Close()
	tr := tar.NewReader(rc)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		parts, _ := purePosixParts(h.Name)
		target := filepath.Join(destination, filepath.FromSlash(path.Join(parts...)))
		parent := destination
		for _, p := range parts[:len(parts)-1] {
			parent = filepath.Join(parent, p)
			if isSymlink(parent) {
				return fmt.Errorf("%w: staging symlink forbidden", ErrUnsafeRelease)
			}
			if err := os.Mkdir(parent, 0o755); err != nil && !os.IsExist(err) {
				return err
			}
		}
		if tarIsDir(h) {
			if isSymlink(target) {
				return fmt.Errorf("%w: staging symlink forbidden", ErrUnsafeRelease)
			}
			if err := os.Mkdir(target, 0o755); err != nil && !os.IsExist(err) {
				return err
			}
			continue
		}
		mode := os.FileMode(0o644)
		if h.Mode&0o111 != 0 {
			mode = 0o755
		}
		f, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL|noFollow, mode)
		if err != nil {
			return err
		}
		n, err := io.Copy(f, io.LimitReader(tr, h.Size+1))
		cerr := f.Close()
		if err != nil {
			return err
		}
		if cerr != nil {
			return cerr
		}
		if n > h.Size {
			return fmt.Errorf("%w: release member size mismatch", ErrUnsafeRelease)
		}
		if n != h.Size {
			return fmt.Errorf("%w: truncated release member", ErrUnsafeRelease)
		}
	}
}
