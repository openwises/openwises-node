//go:build linux

package wsfiles

import (
	"archive/zip"
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func setup(t *testing.T) (*os.File, string, string) {
	t.Helper()
	base := t.TempDir()
	ws := filepath.Join(base, "workspace")
	other := filepath.Join(base, "other")
	for _, d := range []string{ws, filepath.Join(ws, "proj", "sub"), other} {
		if err := os.MkdirAll(d, 0700); err != nil {
			t.Fatal(err)
		}
	}
	os.WriteFile(filepath.Join(ws, "a.txt"), []byte("hello"), 0600)
	os.WriteFile(filepath.Join(ws, "proj", "sub", "b.txt"), []byte("deep"), 0600)
	os.WriteFile(filepath.Join(other, "secret.txt"), []byte("SECRET"), 0600)
	os.Symlink(filepath.Join(other, "secret.txt"), filepath.Join(ws, "link.txt"))
	os.Symlink(other, filepath.Join(ws, "linkdir"))
	root, err := os.Open(ws)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	return root, ws, other
}

func TestCleanRefusesTraversal(t *testing.T) {
	for _, p := range []string{"..", "../x", "a/../../x", "/etc/passwd", "a\\..\\b", "a\x00b", "a\nb", string([]byte{0xff})} {
		if _, err := Clean(p); err == nil {
			t.Errorf("Clean(%q) accepted", p)
		}
	}
	if c, err := Clean("./a//b/"); err != nil || c != "a/b" {
		t.Fatalf("Clean = %q %v", c, err)
	}
	for _, n := range []string{"", ".", "..", "a/b", "/a", "a\x01"} {
		if ValidName(n) {
			t.Errorf("ValidName(%q)", n)
		}
	}
}

func TestNoEscapeThroughAnyOperation(t *testing.T) {
	root, _, other := setup(t)
	bad := []string{"../other/secret.txt", "link.txt", "linkdir/secret.txt", "linkdir", "/" + other + "/secret.txt", "proj/../../other/secret.txt"}
	for _, p := range bad {
		var buf bytes.Buffer
		if err := Copy(root, p, &buf); err == nil || strings.Contains(buf.String(), "SECRET") {
			t.Errorf("Copy(%q) escaped: %v %q", p, err, buf.String())
		}
		if _, err := List(root, p); err == nil {
			t.Errorf("List(%q) escaped", p)
		}
		if err := Zip(root, p, io.Discard); err == nil {
			t.Errorf("Zip(%q) escaped", p)
		}
		if _, err := Save(root, p, "x.txt", strings.NewReader("x"), 10); err == nil {
			t.Errorf("Save into %q escaped", p)
		}
	}
	if _, err := Save(root, "", "../evil.txt", strings.NewReader("x"), 10); !errors.Is(err, ErrBadPath) {
		t.Errorf("Save name traversal: %v", err)
	}
	if _, err := os.Stat(filepath.Join(other, "x.txt")); err == nil {
		t.Fatal("file written outside the workspace")
	}
}

func TestListHidesLinksAndSorts(t *testing.T) {
	root, _, _ := setup(t)
	es, err := List(root, "")
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range es {
		names = append(names, e.Name)
	}
	if strings.Join(names, ",") != "proj,a.txt" {
		t.Fatalf("names %v", names)
	}
}

func TestSaveKeepsExistingAndLimits(t *testing.T) {
	root, ws, _ := setup(t)
	n, err := Save(root, "", "a.txt", strings.NewReader("new"), 10)
	if err != nil || n != "a (1).txt" {
		t.Fatalf("save %q %v", n, err)
	}
	if b, _ := os.ReadFile(filepath.Join(ws, "a.txt")); string(b) != "hello" {
		t.Fatal("existing file overwritten")
	}
	if _, err := Save(root, "proj", "big.bin", strings.NewReader(strings.Repeat("x", 11)), 10); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("limit: %v", err)
	}
	if _, err := os.Stat(filepath.Join(ws, "proj", "big.bin")); err == nil {
		t.Fatal("oversized upload left behind")
	}
}

func TestZipFolder(t *testing.T) {
	root, _, _ := setup(t)
	var buf bytes.Buffer
	if err := Zip(root, "", &buf); err != nil {
		t.Fatal(err)
	}
	zr, err := zip.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, f := range zr.File {
		names = append(names, f.Name)
	}
	got := strings.Join(names, ",")
	if got != "a.txt,proj/,proj/sub/,proj/sub/b.txt" {
		t.Fatalf("zip entries %s", got)
	}
	if err := zipLimit(root, "", io.Discard, 3); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("zip limit: %v", err)
	}
	if ZipName("") != "workspace.zip" || ZipName("proj/sub") != "sub.zip" {
		t.Fatal("zip name")
	}
}
