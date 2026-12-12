package ops

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// Unit tests of the ops-pages host side (release archive, private update
// clone transport, staging, pinned apply script, distribution helpers).
// Only temporary directories and in-process fakes are used: no network,
// git, systemctl, sudo or process execution.

type tarEntry struct {
	name string
	typ  byte
	mode int64
	data string
	link string
}

func makeTarGz(t *testing.T, entries []tarEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		h := &tar.Header{Name: e.name, Typeflag: e.typ, Mode: e.mode, Size: int64(len(e.data)), Linkname: e.link,
			ModTime: time.Unix(1793000000, 0), Format: tar.FormatGNU}
		if e.typ == 0 {
			h.Typeflag = tar.TypeReg
		}
		if h.Typeflag != tar.TypeReg {
			h.Size = 0
		}
		if h.Mode == 0 {
			h.Mode = 0o644
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if h.Typeflag == tar.TypeReg {
			io.WriteString(tw, e.data)
		}
	}
	tw.Close()
	gz.Close()
	return buf.Bytes()
}

func headers(names ...string) []*tar.Header {
	var out []*tar.Header
	for _, n := range names {
		typ := byte(tar.TypeReg)
		if strings.HasSuffix(n, "/") {
			typ = tar.TypeDir
		}
		out = append(out, &tar.Header{Name: n, Typeflag: typ, Mode: 0o644})
	}
	return out
}

func TestValidateReleaseMembers(t *testing.T) {
	ok := [][]string{
		{"platform/", "platform/app/", "platform/app/web.py"},
		{"platform/app/web.py", "platform/README.md"},
	}
	for _, names := range ok {
		if _, err := ValidateReleaseMembers(headers(names...), true); err != nil {
			t.Errorf("%v: %v", names, err)
		}
	}
	bad := [][]string{
		{"/platform/app/web.py"}, {"platform/../x"}, {"./platform/app/web.py"}, {"platform//app/web.py"},
		{"other/app/web.py"}, {"platform/venv/x"}, {"platform/app/__pycache__/a.pyc"}, {"platform/data/x"},
		{"platform/.env"}, {"platform/app/x.db"}, {"platform/k.pem"}, {"platform/a\\b"}, {"platform/a\nb"},
		{"platform/app/web.py", "PLATFORM/app/web.py"}, {"platform/README.md"}, {""},
	}
	for _, names := range bad {
		if _, err := ValidateReleaseMembers(headers(names...), true); !errors.Is(err, ErrUnsafeRelease) {
			t.Errorf("%q accepted (%v)", names, err)
		}
	}
	link := []*tar.Header{{Name: "platform/app/web.py", Typeflag: tar.TypeReg}, {Name: "platform/l", Typeflag: tar.TypeSymlink}}
	if _, err := ValidateReleaseMembers(link, true); err == nil {
		t.Error("symlink accepted")
	}
	suid := []*tar.Header{{Name: "platform/app/web.py", Typeflag: tar.TypeReg, Mode: 0o4755}}
	if _, err := ValidateReleaseMembers(suid, true); err == nil {
		t.Error("setuid accepted")
	}
	big := []*tar.Header{{Name: "platform/app/web.py", Typeflag: tar.TypeReg, Size: ReleaseMaxExpandedBytes + 1}}
	if _, err := ValidateReleaseMembers(big, true); err == nil {
		t.Error("expanded limit not enforced")
	}
}

func TestSafeExtractRelease(t *testing.T) {
	dir := t.TempDir()
	blob := filepath.Join(dir, "p.tar.gz")
	os.WriteFile(blob, makeTarGz(t, []tarEntry{{name: "platform/", typ: tar.TypeDir, mode: 0o755},
		{name: "platform/app/web.py", data: "print(1)\n"}, {name: "platform/scripts/run.sh", mode: 0o755, data: "#!/bin/sh\n"}}), 0o600)
	stage := filepath.Join(dir, "staging")
	os.Mkdir(stage, 0o755)
	if err := SafeExtractRelease(OpenGzipFile(blob), stage); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(stage, "platform", "app", "web.py"))
	if string(b) != "print(1)\n" {
		t.Errorf("content %q", b)
	}
	if fi, _ := os.Stat(filepath.Join(stage, "platform", "scripts", "run.sh")); fi.Mode().Perm()&0o100 == 0 {
		t.Error("executable bit lost")
	}
	// existing file: O_EXCL refuses to overwrite
	if err := SafeExtractRelease(OpenGzipFile(blob), stage); err == nil {
		t.Error("second extraction over existing files succeeded")
	}
	// symlinked staging directory
	link := filepath.Join(dir, "link")
	os.Symlink(stage, link)
	if err := SafeExtractRelease(OpenGzipFile(blob), link); !errors.Is(err, ErrUnsafeRelease) {
		t.Errorf("symlinked staging: %v", err)
	}
	// a symlinked parent inside the staging tree
	stage2 := filepath.Join(dir, "s2")
	os.Mkdir(stage2, 0o755)
	os.Symlink(dir, filepath.Join(stage2, "platform"))
	if err := SafeExtractRelease(OpenGzipFile(blob), stage2); !errors.Is(err, ErrUnsafeRelease) {
		t.Errorf("symlinked parent: %v", err)
	}
}

func TestGitPackagePath(t *testing.T) {
	for _, ok := range []string{"git+repo:releases/p.tar.gz", "git+repo:releases/1.0/p-1.0.tar.gz"} {
		if _, err := GitPackagePath(ok); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	if _, err := GitPackagePath("https://x/releases/p.tar.gz"); err == nil || err.Error() != "Not a private repository package" {
		t.Errorf("non-git url: %v", err)
	}
	for _, bad := range []string{"git+repo:", "git+repo:/releases/p.tar.gz", "git+repo:releases/../p.tar.gz",
		"git+repo:other/p.tar.gz", "git+repo:releases/p.zip", "git+repo:releases\\p.tar.gz", "git+repo:releases/a:b.tar.gz",
		"git+repo:releases/p\n.tar.gz"} {
		if _, err := GitPackagePath(bad); err == nil || err.Error() != "Invalid repository package path" {
			t.Errorf("%q: %v", bad, err)
		}
	}
}

type fakeGit struct {
	calls [][]string
	out   map[string][]byte
	fail  map[string]bool
}

func (f *fakeGit) Git(_ context.Context, _ string, args ...string) ([]byte, error) {
	f.calls = append(f.calls, args)
	if f.fail[args[0]] {
		return nil, &GitError{errGitAccess}
	}
	return f.out[args[0]], nil
}

func TestGitUpdates(t *testing.T) {
	repo := t.TempDir()
	if _, _, err := (GitUpdates{RepoDir: repo, Git: &fakeGit{}}).ReadManifest(context.Background()); err == nil ||
		err.Error() != "Expected a dedicated private update clone" {
		t.Fatalf("no .git: %v", err)
	}
	os.Mkdir(filepath.Join(repo, ".git"), 0o755)
	rev := strings.Repeat("a", 40)
	g := &fakeGit{out: map[string][]byte{"rev-parse": []byte(rev + "\n"), "show": []byte(`{"version":"2"}`)}}
	raw, got, err := (GitUpdates{RepoDir: repo, Git: g}).ReadManifest(context.Background())
	if err != nil || got != rev || string(raw) != `{"version":"2"}` {
		t.Fatalf("manifest %q %q %v", raw, got, err)
	}
	if strings.Join(g.calls[0], " ") != "fetch --no-tags origin refs/heads/main" ||
		strings.Join(g.calls[2], " ") != "show "+rev+":releases/latest.json" {
		t.Errorf("calls %v", g.calls)
	}
	for _, name := range []string{UpdateLockName, LegacyUpdateLockName} {
		if _, err := os.Stat(filepath.Join(repo, ".git", name)); err != nil {
			t.Errorf("lock file %s: %v", name, err)
		}
	}
	g.out["show"] = bytes.Repeat([]byte("x"), 1024*1024+1)
	if _, _, err := (GitUpdates{RepoDir: repo, Git: g}).ReadManifest(context.Background()); err == nil ||
		err.Error() != "Private update manifest is too large" {
		t.Errorf("large manifest: %v", err)
	}
	if _, err := (GitUpdates{RepoDir: repo, Git: g}).FetchPackage(context.Background(), "git+repo:releases/p.tar.gz", "zz"); err == nil ||
		err.Error() != "Private update manifest lacks a pinned commit" {
		t.Errorf("unpinned: %v", err)
	}
	g.fail = map[string]bool{"merge-base": true}
	g.calls = nil
	if _, err := (GitUpdates{RepoDir: repo, Git: g}).FetchPackage(context.Background(), "git+repo:releases/p.tar.gz", rev); err == nil {
		t.Error("non-ancestor commit accepted")
	}
	if len(g.calls) != 3 || g.calls[2][0] != "merge-base" {
		t.Errorf("calls %v", g.calls)
	}
}

type fakeRT struct {
	status int
	body   []byte
	err    error
	ua     string
}

func (f *fakeRT) RoundTrip(r *http.Request) (*http.Response, error) {
	f.ua = r.Header.Get("User-Agent")
	if f.err != nil {
		return nil, f.err
	}
	st := f.status
	if st == 0 {
		st = 200
	}
	return &http.Response{StatusCode: st, Status: http.StatusText(st), Header: http.Header{},
		Body: io.NopCloser(bytes.NewReader(f.body)), Request: r}, nil
}

func TestStageUpdate(t *testing.T) {
	pkg := makeTarGz(t, []tarEntry{{name: "platform/app/web.py", data: "x"}})
	sum := sha256.Sum256(pkg)
	sha := hex.EncodeToString(sum[:])
	dir := t.TempDir()
	rt := &fakeRT{body: pkg}
	req := StageRequest{Version: "1.0.61", PackageURL: "https://example.invalid/p.tar.gz", SHA256: strings.ToUpper(sha),
		UpdatesDir: filepath.Join(dir, "updates"), HTTP: UpdateHTTP{Client: &http.Client{Transport: rt}, UserAgent: "ua/1"}}
	stage, err := StageUpdate(context.Background(), req)
	if err != nil || stage != filepath.Join(dir, "updates", "1.0.61", "staging") || rt.ua != "ua/1" {
		t.Fatalf("stage %q %v ua %q", stage, err, rt.ua)
	}
	for _, c := range []struct {
		mut  func(*StageRequest)
		want string
	}{
		{func(r *StageRequest) { r.PackageURL = "" }, "更新源没有提供下载地址"},
		{func(r *StageRequest) { r.SHA256 = "" }, "更新源没有提供 SHA-256 校验值，已拒绝（安全要求）"},
		{func(r *StageRequest) { r.GitMode = true }, "私有仓库更新模式拒绝其他来源的缓存包，请重新检查更新"},
		{func(r *StageRequest) { r.SHA256 = strings.Repeat("0", 64) }, "更新包 SHA-256 校验不通过，已拒绝"},
		{func(r *StageRequest) { r.PackageURL = "git+repo:releases/p.tar.gz" }, "私有更新仓库读取失败，请检查授权、有效期并重新检查更新"},
	} {
		r := req
		c.mut(&r)
		if _, err := StageUpdate(context.Background(), r); err == nil || err.Error() != c.want || !IsUpdateError(err) {
			t.Errorf("want %q, got %v", c.want, err)
		}
	}
	rt.status = 503
	if _, err := StageUpdate(context.Background(), req); err == nil || err.Error() != "HTTP Error 503: Service Unavailable" || IsUpdateError(err) {
		t.Errorf("http 503: %v", err)
	}
	rt.status, rt.err = 0, errors.New("down")
	if _, err := StageUpdate(context.Background(), req); err == nil || err.Error() != "<urlopen error down>" {
		t.Errorf("transport: %v", err)
	}
}

func TestPinnedApplyScriptFailsClosed(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "apply-update.sh")
	os.WriteFile(p, []byte("#!/bin/bash\nexit 0\n"), 0o755)
	sum := sha256.Sum256([]byte("#!/bin/bash\nexit 0\n"))
	good := hex.EncodeToString(sum[:])
	if got, err := (PinnedApplyScript{Path: p, SHA256: good}).Script(); err != nil || got != p {
		t.Fatalf("pinned script: %q %v", got, err)
	}
	link := filepath.Join(dir, "link.sh")
	os.Symlink(p, link)
	for _, s := range []PinnedApplyScript{{}, {Path: p}, {Path: "rel.sh", SHA256: good}, {Path: p, SHA256: strings.Repeat("0", 64)},
		{Path: filepath.Join(dir, "missing.sh"), SHA256: good}, {Path: link, SHA256: good}} {
		if _, err := s.Script(); err != ErrUpdateScriptMissing {
			t.Errorf("%+v: %v", s, err)
		}
		// Run re-verifies before anything is executed
		if _, err := s.Run(context.Background(), ApplyRequest{}); err != ErrUpdateScriptMissing {
			t.Errorf("run %+v: %v", s, err)
		}
	}
	if ErrUpdateScriptMissing.Error() != "缺少更新脚本 scripts/apply-update.sh" {
		t.Error(ErrUpdateScriptMissing)
	}
}

func TestScanBannedAndShippable(t *testing.T) {
	src := t.TempDir()
	files := map[string]string{
		"a.py":                 "x = 1\n__" + "author__ = 'x'\n",
		"b.md":                 "ok\rMAG" + "PIE copy" + "right (C) 2026\n",
		"c.bin":                "mag" + "pie",
		"d.txt":                "\xff\xfe",
		"node_modules/n.js":    "mag" + "pie",
		"pkg/__pycache__/x.py": "mag" + "pie",
		"z.pyc":                "x",
		"app.txt":              "fine",
		"app/x.txt":            "@" + "author me",
	}
	for rel, data := range files {
		p := filepath.Join(src, filepath.FromSlash(rel))
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, []byte(data), 0o644)
	}
	hits := ScanBanned(src)
	want := []BannedHit{{"a.py", 2, AuthorMarker}, {"app/x.txt", 1, AuthorMarker}, {"b.md", 2, BannedMarker}, {"b.md", 3, AuthorMarker}}
	if len(hits) != len(want) {
		t.Fatalf("hits %v", hits)
	}
	for i := range want {
		if hits[i] != want[i] {
			t.Errorf("hit %d %v, want %v", i, hits[i], want[i])
		}
	}
	ship, err := ShippableFiles(src)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, f := range ship {
		names = append(names, f.Rel)
	}
	// component-wise order: app/x.txt sorts before app.txt
	if strings.Join(names, ",") != "a.py,app/x.txt,app.txt,b.md,c.bin,d.txt" {
		t.Errorf("shippable %v", names)
	}
	if ScanBanned(filepath.Join(src, "missing")) != nil {
		t.Error("missing dir has hits")
	}
}

func TestPySplitLines(t *testing.T) {
	got := pySplitLines("a\r\nb\rc\n\nd\x1ce ")
	if strings.Join(got, "|") != "a|b|c||d|e" {
		t.Errorf("%q", got)
	}
	if len(pySplitLines("")) != 0 || len(pySplitLines("x\n")) != 1 {
		t.Error("edge cases")
	}
}

func TestWatermarkedPackage(t *testing.T) {
	src := t.TempDir()
	os.MkdirAll(filepath.Join(src, "app"), 0o755)
	os.WriteFile(filepath.Join(src, "app", "m.py"), []byte("print()\n"), 0o644)
	os.MkdirAll(filepath.Join(src, ".git"), 0o755)
	os.WriteFile(filepath.Join(src, ".git", "config"), []byte("x"), 0o644)
	out := t.TempDir()
	now := time.Unix(1793000000, 0)
	p, err := BuildWatermarkedPackage("DIST-1", "acme", src, out, now)
	if err != nil || p != filepath.Join(out, "DIST-1.zip") {
		t.Fatalf("%q %v", p, err)
	}
	b, _ := os.ReadFile(p)
	zr, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil || len(zr.File) != 2 || zr.File[0].Name != "WATERMARK.txt" || zr.File[1].Name != "app/m.py" {
		t.Fatalf("entries %v", err)
	}
	rc, _ := zr.File[0].Open()
	wm, _ := io.ReadAll(rc)
	if string(wm) != "订单号: DIST-1\n买家: acme\n发放时间: 2026-10-26T07:33:20+00:00\n本代码包仅供该订单买家私有使用，禁止二次分发。\n" {
		t.Errorf("watermark %q", wm)
	}
	if pyISOFormat(now.Add(1500*time.Microsecond)) != "2026-10-26T07:33:20.001500+00:00" {
		t.Error(pyISOFormat(now.Add(1500 * time.Microsecond)))
	}
}

func TestGenerateDeployKey(t *testing.T) {
	pub, priv, err := GenerateDeployKey()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(pub, "ssh-ed25519 ") || !strings.HasSuffix(pub, " "+DeployKeyComment) {
		t.Errorf("pub %q", pub)
	}
	k, err := ssh.ParseRawPrivateKey([]byte(priv))
	if err != nil {
		t.Fatal(err)
	}
	signer, _ := ssh.NewSignerFromKey(k)
	if strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey()))) != strings.TrimSuffix(pub, " "+DeployKeyComment) {
		t.Error("public key does not match the private key")
	}
}

func TestGitHubClient(t *testing.T) {
	rt := &ghRT{status: 422, body: strings.Repeat("é", 300)}
	c := GitHubClient{HTTP: &http.Client{Transport: rt}}
	_, err := c.Call(context.Background(), "ghp_x", "POST", "/user/repos", []byte(`{"a": 1}`))
	var he *GitHubHTTPError
	if !errors.As(err, &he) || he.Code != 422 || len([]rune(he.Detail)) != 200 {
		t.Fatalf("http error %v", err)
	}
	if rt.req.URL.String() != "https://api.github.com/user/repos" || rt.req.Header.Get("Authorization") != "Bearer ghp_x" ||
		rt.req.Header.Get("X-GitHub-Api-Version") != GitHubAPIVersion || rt.req.Header.Get("Accept") != "application/vnd.github+json" {
		t.Errorf("request %v %v", rt.req.URL, rt.req.Header)
	}
	if _, ok := rt.req.Context().Deadline(); !ok {
		t.Error("no per-call deadline")
	}
	rt.status, rt.body = 200, `{"login":"octo"}`
	b, err := c.Call(context.Background(), "t", "GET", "/user", nil)
	if err != nil || string(b) != `{"login":"octo"}` || rt.req.Body != nil && rt.req.ContentLength != 0 {
		t.Errorf("get %q %v", b, err)
	}
}

type ghRT struct {
	status int
	body   string
	req    *http.Request
}

func (g *ghRT) RoundTrip(r *http.Request) (*http.Response, error) {
	g.req = r
	return &http.Response{StatusCode: g.status, Status: "x", Header: http.Header{},
		Body: io.NopCloser(strings.NewReader(g.body)), Request: r}, nil
}
