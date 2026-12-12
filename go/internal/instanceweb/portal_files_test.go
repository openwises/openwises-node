//go:build linux

package instanceweb

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"openwises/platform/internal/wsfiles"
)

// fakeFiles runs the job's operations in-process against dirs[osUser],
// the same internal/wsfiles code the root job uses after dropping to the
// buyer's uid.
type fakeFiles struct {
	dirs  map[string]string
	calls []string
}

func (f *fakeFiles) Run(_ context.Context, args []string, in io.Reader, out io.Writer) error {
	fs := flag.NewFlagSet("x", flag.ContinueOnError)
	user, op, p, name := fs.String("os-user", "", ""), fs.String("op", "", ""), fs.String("path", "", ""), fs.String("name", "", "")
	if err := fs.Parse(args); err != nil {
		return &WorkspaceFilesError{"refused"}
	}
	f.calls = append(f.calls, *user+" "+*op+" "+*p)
	dir, ok := f.dirs[*user]
	if !ok {
		return &WorkspaceFilesError{"refused"}
	}
	root, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	wrap := func(err error) error {
		switch err {
		case nil:
			return nil
		case wsfiles.ErrBadPath:
			return &WorkspaceFilesError{"bad_path"}
		case wsfiles.ErrNotFound:
			return &WorkspaceFilesError{"not_found"}
		case wsfiles.ErrTooLarge:
			return &WorkspaceFilesError{"too_large"}
		}
		return &WorkspaceFilesError{"refused"}
	}
	switch *op {
	case "list":
		es, err := wsfiles.List(root, *p)
		if err != nil {
			return wrap(err)
		}
		return json.NewEncoder(out).Encode(map[string]any{"entries": es})
	case "put":
		n, err := wsfiles.Save(root, *p, *name, in, 16)
		if err != nil {
			return wrap(err)
		}
		return json.NewEncoder(out).Encode(map[string]string{"name": n})
	}
	kind, size, err := wsfiles.Kind(root, *p)
	if err != nil {
		return wrap(err)
	}
	if kind == "dir" {
		json.NewEncoder(out).Encode(map[string]any{"kind": "zip", "name": wsfiles.ZipName(*p)})
		return wrap(wsfiles.Zip(root, *p, out))
	}
	json.NewEncoder(out).Encode(map[string]any{"kind": "file", "name": filepath.Base(*p), "size": size})
	return wrap(wsfiles.Copy(root, *p, out))
}

func filesApp(t *testing.T) (*App, *fakeFiles, string, string) {
	t.Helper()
	a := publicOffersApp(t)
	base := t.TempDir()
	mine, other := filepath.Join(base, "alice"), filepath.Join(base, "bob")
	os.MkdirAll(filepath.Join(mine, "proj"), 0700)
	os.MkdirAll(other, 0700)
	os.WriteFile(filepath.Join(mine, "notes.txt"), []byte("mine"), 0600)
	os.WriteFile(filepath.Join(other, "secret.txt"), []byte("SECRET"), 0600)
	os.Symlink(filepath.Join(other, "secret.txt"), filepath.Join(mine, "peek.txt"))
	f := &fakeFiles{dirs: map[string]string{"u_alice": mine, "u_bob": other}}
	a.WorkspaceFiles = f
	if _, err := a.Store.DB.Exec("INSERT INTO ide_access(user_id,port,pw_hash,updated_at) VALUES(1,18121,'x',1)"); err != nil {
		t.Fatal(err)
	}
	return a, f, mine, other
}

func filesGet(a *App, p string, c *http.Cookie) *httptest.ResponseRecorder {
	req := httptest.NewRequest("GET", "https://node.example.invalid"+p, nil)
	req.RemoteAddr = "testclient:50000"
	req.AddCookie(&http.Cookie{Name: "lang", Value: "zh"})
	if c != nil {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	a.ServeHTTP(rec, req)
	return rec
}

func filesUpload(a *App, p, csrf, name, body string, c *http.Cookie) *httptest.ResponseRecorder {
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	mw.WriteField("csrf", csrf)
	fw, _ := mw.CreateFormFile("files", name)
	fw.Write([]byte(body))
	mw.Close()
	req := httptest.NewRequest("POST", "https://node.example.invalid"+p, &buf)
	req.RemoteAddr = "testclient:50000"
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.AddCookie(c)
	rec := httptest.NewRecorder()
	a.ServeHTTP(rec, req)
	return rec
}

func TestPortalFilesListAndDownload(t *testing.T) {
	a, f, _, _ := filesApp(t)
	c := userCookie(t, a, 1)
	rec := filesGet(a, "/portal/files", c)
	body := rec.Body.String()
	if rec.Code != 200 || !strings.Contains(body, "notes.txt") || !strings.Contains(body, "proj/") || strings.Contains(body, "peek.txt") ||
		!strings.Contains(body, "每个文件最大 100 MB") {
		t.Fatalf("list %d %s", rec.Code, body)
	}
	rec = filesGet(a, "/portal/files/download?p=notes.txt", c)
	if rec.Code != 200 || rec.Body.String() != "mine" || !strings.Contains(rec.Header().Get("Content-Disposition"), "notes.txt") {
		t.Fatalf("download %d %q %v", rec.Code, rec.Body.String(), rec.Header())
	}
	rec = filesGet(a, "/portal/files/download?p=proj", c)
	if rec.Code != 200 || rec.Header().Get("Content-Type") != "application/zip" || !strings.HasPrefix(rec.Body.String(), "PK") {
		t.Fatalf("zip %d %v", rec.Code, rec.Header())
	}
	for _, call := range f.calls {
		if !strings.HasPrefix(call, "u_alice ") {
			t.Fatalf("job ran for another account: %v", f.calls)
		}
	}
}

func TestPortalFilesNoTraversalNoOtherUser(t *testing.T) {
	a, f, _, _ := filesApp(t)
	c := userCookie(t, a, 1)
	for _, p := range []string{"../bob/secret.txt", "peek.txt", "/etc/passwd", "proj/../../bob/secret.txt", "..%2Fbob%2Fsecret.txt"} {
		rec := filesGet(a, "/portal/files/download?p="+p, c)
		if rec.Code == 200 || strings.Contains(rec.Body.String(), "SECRET") {
			t.Fatalf("%s escaped: %d %q", p, rec.Code, rec.Body.String())
		}
		rec = filesGet(a, "/portal/files?p="+p, c)
		if strings.Contains(rec.Body.String(), "secret.txt") {
			t.Fatalf("%s listed another account", p)
		}
	}
	rec := filesUpload(a, "/portal/files/upload?p=..%2Fbob", "c", "x.txt", "x", c)
	if rec.Code != 303 {
		t.Fatalf("upload traversal %d", rec.Code)
	}
	if _, err := os.Stat(filepath.Join(f.dirs["u_bob"], "x.txt")); err == nil {
		t.Fatal("upload reached another account")
	}
	for _, call := range f.calls {
		if !strings.HasPrefix(call, "u_alice ") {
			t.Fatalf("job ran for another account: %v", f.calls)
		}
	}
}

func TestPortalFilesUpload(t *testing.T) {
	a, _, mine, _ := filesApp(t)
	c := userCookie(t, a, 1)
	if rec := filesUpload(a, "/portal/files/upload?p=proj", "wrong", "a.txt", "hi", c); rec.Code != 403 {
		t.Fatalf("bad csrf %d", rec.Code)
	}
	if _, err := os.Stat(filepath.Join(mine, "proj", "a.txt")); err == nil {
		t.Fatal("upload without csrf")
	}
	rec := filesUpload(a, "/portal/files/upload?p=proj", "c", `C:\Users\x\..\a.txt`, "hi", c)
	if rec.Code != 303 || rec.Header().Get("Location") != "/portal/files?p=proj" {
		t.Fatalf("upload %d %v", rec.Code, rec.Header())
	}
	if b, _ := os.ReadFile(filepath.Join(mine, "proj", "a.txt")); string(b) != "hi" {
		t.Fatalf("saved %q", b)
	}
	filesUpload(a, "/portal/files/upload?p=proj", "c", "big.bin", strings.Repeat("x", 17), c)
	if _, err := os.Stat(filepath.Join(mine, "proj", "big.bin")); err == nil {
		t.Fatal("over-limit upload kept")
	}
}

func TestPortalFilesGates(t *testing.T) {
	a, f, _, _ := filesApp(t)
	if rec := filesGet(a, "/portal/files", nil); rec.Code != 303 || !strings.Contains(rec.Header().Get("Location"), "/portal/login") {
		t.Fatalf("anonymous %d", rec.Code)
	}
	if rec := filesGet(a, "/portal/files/download?p=notes.txt", nil); rec.Code != 303 {
		t.Fatalf("anonymous download %d", rec.Code)
	}
	c := userCookie(t, a, 1)
	a.Store.DB.Exec("UPDATE users SET expires_at=1 WHERE id=1")
	if rec := filesGet(a, "/portal/files/download?p=notes.txt", c); rec.Code == 200 {
		t.Fatal("expired plan downloaded")
	}
	a.Store.DB.Exec("UPDATE users SET expires_at=9999999999 WHERE id=1")
	a.Store.DB.Exec("DELETE FROM ide_access")
	if rec := filesGet(a, "/portal/files/download?p=notes.txt", c); rec.Code == 200 {
		t.Fatal("no IDE downloaded")
	}
	if len(f.calls) != 0 {
		t.Fatalf("job ran while gated: %v", f.calls)
	}
}
