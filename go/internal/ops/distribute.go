package ops

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"
)

// Host side of platform/app/distribute.py (vendor-only code distribution):
// the GitHub REST transport, the pre-distribution banned-word scan, the
// shippable file list, the order-watermarked zip and the read-only deploy
// key pair. The distribution records (issue/renew/revoke/expiry) live with
// the HTTP layer in internal/instanceweb.

// GitHubAPIVersion is the X-GitHub-Api-Version distribute._gh_api sends.
const GitHubAPIVersion = "2022-11-28"

// GitHubHTTPError is urllib's HTTPError on a GitHub call: the status and
// the first 200 characters of the body (distribute's "GitHub API 失败").
type GitHubHTTPError struct {
	Code   int
	Detail string
}

func (e *GitHubHTTPError) Error() string {
	return fmt.Sprintf("GitHub API 失败 (%d): %s", e.Code, e.Detail)
}

// GitHubClient is distribute._gh_api's transport.
type GitHubClient struct {
	HTTP    *http.Client // nil: http.DefaultClient (20 s per call)
	BaseURL string       // default https://api.github.com
}

// Call sends method path with an optional JSON body (nil: no body) and
// returns the response body. A non-2xx answer is a *GitHubHTTPError; a
// transport failure is returned as is (Python lets URLError propagate).
func (g GitHubClient) Call(ctx context.Context, token, method, path string, body []byte) ([]byte, error) {
	base := g.BaseURL
	if base == "" {
		base = "https://api.github.com"
	}
	c := g.HTTP
	if c == nil {
		c = http.DefaultClient
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second) // urlopen(timeout=20)
	defer cancel()
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, base+path, rd)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", GitHubAPIVersion)
	if body != nil {
		// urllib's default for a request with data
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		if !utf8.Valid(b) {
			return nil, fmt.Errorf("UnicodeDecodeError: GitHub error body is not UTF-8")
		}
		r := []rune(string(b))
		if len(r) > 200 {
			r = r[:200]
		}
		return nil, &GitHubHTTPError{resp.StatusCode, string(r)}
	}
	return b, nil
}

// ---------- banned words / author markers ----------

// BannedWord is a word distributed code may not contain (case-insensitive),
// known only by the SHA-256 of its lower-case form and its length: the
// program recognises it without holding it.
type BannedWord struct {
	Len int
	Sum string // hex SHA-256 of the lower-case word
}

// BannedWords may not appear in distributed code.
var BannedWords = []BannedWord{{6, "8a88fbb234ec0452991a71276cb1be9e6aca02cafbe4718831d165373b968a9b"}}

// containsBanned reports whether the lower-cased line low holds w.
func containsBanned(low string, w BannedWord) bool {
	want, err := hex.DecodeString(w.Sum)
	if err != nil || len(want) != sha256.Size {
		return false
	}
	for i := 0; i+w.Len <= len(low); i++ {
		if s := sha256.Sum256([]byte(low[i : i+w.Len])); bytes.Equal(s[:], want) {
			return true
		}
	}
	return false
}

var authorPatterns = []*regexp.Regexp{
	regexp.MustCompile("__" + `author__\s*=`),
	regexp.MustCompile("@" + `author\b`),
	regexp.MustCompile(`(?i)^\s*` + "author" + `\s*[:=]`),
	regexp.MustCompile(`(?i)copy` + `right\s*\(c\)`),
}

// AuthorMarker is the hit word reported for an author pattern.
const AuthorMarker = "作者标记"

// BannedMarker is the hit word reported for a banned word: the word itself
// is never written into messages, logs or fixtures.
const BannedMarker = "违禁词"

var scanTextExts = map[string]bool{".py": true, ".html": true, ".js": true, ".css": true, ".md": true, ".txt": true,
	".sh": true, ".json": true, ".yaml": true, ".yml": true, ".toml": true, ".ini": true, ".cfg": true,
	".service": true, ".timer": true}
var scanSkipDirs = map[string]bool{".git": true, "__pycache__": true, "node_modules": true, ".venv": true,
	"venv": true, "dist": true, "build": true}

// BannedHit is one (relative path, line, word) finding.
type BannedHit struct {
	Path string
	Line int
	Word string
}

// sourceFile is one regular file below a source tree.
type sourceFile struct {
	rel   string // slash separated
	parts []string
	path  string
}

// listSourceFiles mirrors sorted(Path(src).rglob("*")) filtered by
// is_file(): symlinked directories are not descended, symlinks to regular
// files count, and the order is component-wise (PurePath ordering).
func listSourceFiles(src string) ([]sourceFile, error) {
	var out []sourceFile
	err := filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if p == src {
				return err
			}
			return nil
		}
		if p == src || d.IsDir() {
			return nil
		}
		fi, err := os.Stat(p) // follows a symlink, as is_file()
		if err != nil || !fi.Mode().IsRegular() {
			return nil
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return nil
		}
		rel = filepath.ToSlash(rel)
		out = append(out, sourceFile{rel: rel, parts: strings.Split(rel, "/"), path: p})
		return nil
	})
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i].parts, out[j].parts
		for k := 0; k < len(a) && k < len(b); k++ {
			if a[k] != b[k] {
				return a[k] < b[k]
			}
		}
		return len(a) < len(b)
	})
	return out, err
}

func skippedSource(parts []string) bool {
	for _, p := range parts {
		if scanSkipDirs[p] || strings.HasSuffix(p, ".pyc") {
			return true
		}
	}
	return false
}

func isDir(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && fi.IsDir()
}

// pySplitLines mirrors str.splitlines().
func pySplitLines(s string) []string {
	var out []string
	start := 0
	rs := []rune(s)
	for i := 0; i < len(rs); i++ {
		r := rs[i]
		switch r {
		case '\n', '\r', '\v', '\f', 0x1c, 0x1d, 0x1e, 0x85, 0x2028, 0x2029:
			out = append(out, string(rs[start:i]))
			if r == '\r' && i+1 < len(rs) && rs[i+1] == '\n' {
				i++
			}
			start = i + 1
		}
	}
	if start < len(rs) {
		out = append(out, string(rs[start:]))
	}
	return out
}

// ScanBanned mirrors distribute.scan_banned.
func ScanBanned(src string) []BannedHit {
	if !isDir(src) {
		return nil
	}
	files, _ := listSourceFiles(src)
	var hits []BannedHit
	for _, f := range files {
		if skippedSource(f.parts) {
			continue
		}
		if !scanTextExts[strings.ToLower(pathSuffix(f.parts[len(f.parts)-1]))] {
			continue
		}
		raw, err := os.ReadFile(f.path)
		if err != nil || !utf8.Valid(raw) {
			continue
		}
		for i, line := range pySplitLines(string(raw)) {
			low := strings.ToLower(line)
			for _, w := range BannedWords {
				if containsBanned(low, w) {
					hits = append(hits, BannedHit{f.rel, i + 1, BannedMarker})
				}
			}
			for _, pat := range authorPatterns {
				if pat.MatchString(line) {
					hits = append(hits, BannedHit{f.rel, i + 1, AuthorMarker})
					break
				}
			}
		}
	}
	return hits
}

// ShippableFile is a file distribute uploads or packs.
type ShippableFile struct {
	Rel, Path string
}

// ShippableFiles mirrors [f for f in sorted(src.rglob("*")) if f.is_file()
// and _shippable(src, f)].
func ShippableFiles(src string) ([]ShippableFile, error) {
	files, err := listSourceFiles(src)
	if err != nil {
		return nil, err
	}
	var out []ShippableFile
	for _, f := range files {
		if !skippedSource(f.parts) {
			out = append(out, ShippableFile{f.rel, f.path})
		}
	}
	return out, nil
}

// pyISOFormat mirrors datetime.isoformat() for an aware UTC time.
func pyISOFormat(t time.Time) string {
	t = t.UTC()
	s := t.Format("2006-01-02T15:04:05")
	if us := t.Nanosecond() / 1000; us != 0 {
		s += fmt.Sprintf(".%06d", us)
	}
	return s + "+00:00"
}

// WatermarkText is the WATERMARK.txt build_watermarked_package embeds.
func WatermarkText(orderID, buyer string, now time.Time) string {
	return "订单号: " + orderID + "\n买家: " + buyer + "\n发放时间: " + pyISOFormat(now) + "\n" +
		"本代码包仅供该订单买家私有使用，禁止二次分发。\n"
}

// BuildWatermarkedPackage mirrors distribute.build_watermarked_package:
// <outDir>/<order_id>.zip with WATERMARK.txt first, then every shippable
// file (deflated, original modification time and mode).
func BuildWatermarkedPackage(orderID, buyer, src, outDir string, now time.Time) (string, error) {
	if !isDir(src) {
		return "", fmt.Errorf("source directory missing")
	}
	if err := os.MkdirAll(outDir, 0o777); err != nil {
		return "", err
	}
	pkg := filepath.Join(outDir, orderID+".zip")
	f, err := os.OpenFile(pkg, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o666)
	if err != nil {
		return "", err
	}
	zw := zip.NewWriter(f)
	fail := func(err error) (string, error) {
		zw.Close()
		f.Close()
		return "", err
	}
	wm := &zip.FileHeader{Name: "WATERMARK.txt", Method: zip.Deflate, Modified: now.Local()}
	wm.SetMode(0o600)
	w, err := zw.CreateHeader(wm)
	if err != nil {
		return fail(err)
	}
	if _, err := io.WriteString(w, WatermarkText(orderID, buyer, now)); err != nil {
		return fail(err)
	}
	files, err := ShippableFiles(src)
	if err != nil {
		return fail(err)
	}
	for _, sf := range files {
		fi, err := os.Stat(sf.Path)
		if err != nil {
			return fail(err)
		}
		h, err := zip.FileInfoHeader(fi)
		if err != nil {
			return fail(err)
		}
		h.Name, h.Method = sf.Rel, zip.Deflate
		w, err := zw.CreateHeader(h)
		if err != nil {
			return fail(err)
		}
		in, err := os.Open(sf.Path)
		if err != nil {
			return fail(err)
		}
		_, err = io.Copy(w, in)
		in.Close()
		if err != nil {
			return fail(err)
		}
	}
	if err := zw.Close(); err != nil {
		f.Close()
		return "", err
	}
	return pkg, f.Close()
}

// DeployKeyComment is the comment ssh-keygen -C gave the deploy keys.
const DeployKeyComment = "dist-deploy-key"

// GenerateDeployKey mirrors distribute._gen_deploy_keypair (ssh-keygen -t
// ed25519 -N "" -C dist-deploy-key) in process: (public line, private key
// in OpenSSH format). Nothing is written to disk.
func GenerateDeployKey() (string, string, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	block, err := ssh.MarshalPrivateKey(priv, DeployKeyComment)
	if err != nil {
		return "", "", err
	}
	sp, err := ssh.NewPublicKey(pub)
	if err != nil {
		return "", "", err
	}
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sp))) + " " + DeployKeyComment
	return line, string(pem.EncodeToMemory(block)), nil
}
