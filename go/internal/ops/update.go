package ops

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	osexec "os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// Host side of platform/app/update.py: feed and package transport,
// download_and_stage (SHA-256 verification + release_archive extraction)
// and the pinned apply-update.sh runner. The update state machine (kv
// settings/state, check/apply/run_scheduled) lives with the HTTP layer in
// internal/instanceweb, which keeps Python's JSON and kv byte formats.

// UpdateUserAgentPrefix is the feed/package User-Agent prefix
// ("<prefix>/<VERSION>"); vendor feed logs key on it.
const UpdateUserAgentPrefix = "openwises-platform"

// UpdateError is update.UpdateError: a message shown to the administrator
// as is (translated when it is a known template).
type UpdateError struct{ Msg string }

func (e *UpdateError) Error() string { return e.Msg }

func updateErr(msg string) error { return &UpdateError{msg} }

// IsUpdateError reports whether err is an UpdateError.
func IsUpdateError(err error) bool {
	var u *UpdateError
	return errors.As(err, &u)
}

// UpdateHTTP is the feed/package transport (urllib.request.urlopen).
type UpdateHTTP struct {
	Client    *http.Client // nil: http.DefaultClient
	UserAgent string       // UpdateUserAgentPrefix + "/" + VERSION
}

// HTTPStatusError mirrors urllib.error.HTTPError's str(): "HTTP Error
// <code>: <reason>".
type HTTPStatusError struct {
	Code   int
	Reason string
}

func (e *HTTPStatusError) Error() string { return fmt.Sprintf("HTTP Error %d: %s", e.Code, e.Reason) }

// URLError mirrors urllib.error.URLError's str(): "<urlopen error ...>".
type URLError struct{ Reason error }

func (e *URLError) Error() string { return fmt.Sprintf("<urlopen error %v>", e.Reason) }
func (e *URLError) Unwrap() error { return e.Reason }

// Open issues GET url (timeout per call) and returns the body; a non-2xx
// answer is an *HTTPStatusError, a transport failure a *URLError.
func (u UpdateHTTP) Open(ctx context.Context, url string, timeout time.Duration) (io.ReadCloser, error) {
	c := u.Client
	if c == nil {
		c = http.DefaultClient
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		cancel()
		return nil, &URLError{err}
	}
	req.Header.Set("User-Agent", u.UserAgent)
	resp, err := c.Do(req)
	if err != nil {
		cancel()
		var ue interface{ Unwrap() error }
		if errors.As(err, &ue) && ue.Unwrap() != nil {
			err = ue.Unwrap()
		}
		return nil, &URLError{err}
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		resp.Body.Close()
		cancel()
		reason := strings.TrimSpace(strings.TrimPrefix(resp.Status, fmt.Sprint(resp.StatusCode)))
		if reason == "" {
			reason = http.StatusText(resp.StatusCode)
		}
		return nil, &HTTPStatusError{resp.StatusCode, reason}
	}
	return struct {
		io.Reader
		io.Closer
	}{resp.Body, closerFunc(func() error { defer cancel(); return resp.Body.Close() })}, nil
}

type closerFunc func() error

func (f closerFunc) Close() error { return f() }

// ReadFeed fetches the feed body (fetch_feed before its JSON checks).
func (u UpdateHTTP) ReadFeed(ctx context.Context, url string) ([]byte, error) {
	rc, err := u.Open(ctx, url, 15*time.Second)
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	return io.ReadAll(rc)
}

// ErrUnsafeUpdateVersion refuses a feed version that could steer the work
// or staging directory (an intentional difference from Python, which joined
// rel["version"] onto <data>/updates unchecked).
var ErrUnsafeUpdateVersion = updateErr("更新源的版本号格式不安全，已拒绝")

var updateVersionRE = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z._-]{0,63}$`)

// UpdateWorkDir returns <updatesDir>/<version> after checking that version
// is a plain name (^[0-9A-Za-z][0-9A-Za-z._-]{0,63}$, no "..") and that the
// cleaned path stays strictly below updatesDir. Nothing is touched.
func UpdateWorkDir(updatesDir, version string) (string, error) {
	if updatesDir == "" || !updateVersionRE.MatchString(version) || strings.Contains(version, "..") {
		return "", ErrUnsafeUpdateVersion
	}
	base := filepath.Clean(updatesDir)
	work := filepath.Clean(filepath.Join(base, version))
	if filepath.Dir(work) != base || !strings.HasPrefix(work, base+string(filepath.Separator)) {
		return "", ErrUnsafeUpdateVersion
	}
	return work, nil
}

// StageRequest describes one download_and_stage call.
type StageRequest struct {
	Version    string // rel["version"]: the work directory name
	PackageURL string
	SHA256     string // lower-case hex from the feed
	GitCommit  string // rel["_git_commit"]
	UpdatesDir string // <data_dir>/updates
	GitMode    bool   // PLATFORM_UPDATE_GIT_DIR is set
	HTTP       UpdateHTTP
	Git        GitUpdates
}

// StageUpdate mirrors update.download_and_stage: download (or read from the
// private clone), verify the mandatory SHA-256, unpack with the release
// policy and require platform/app. It returns the staging directory.
// UpdateError carries Python's texts; other errors are Python's unhandled
// exceptions (the request fails with 500).
func StageUpdate(ctx context.Context, r StageRequest) (string, error) {
	if r.PackageURL == "" {
		return "", updateErr("更新源没有提供下载地址")
	}
	sha := strings.ToLower(r.SHA256)
	if sha == "" {
		return "", updateErr("更新源没有提供 SHA-256 校验值，已拒绝（安全要求）")
	}
	git := strings.HasPrefix(r.PackageURL, GitPackagePrefix)
	if r.GitMode && !git {
		return "", updateErr("私有仓库更新模式拒绝其他来源的缓存包，请重新检查更新")
	}
	work, err := UpdateWorkDir(r.UpdatesDir, r.Version)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(r.UpdatesDir, 0o700); err != nil {
		return "", err
	}
	if _, err := os.Lstat(work); err == nil {
		if err := os.RemoveAll(work); err != nil {
			return "", err
		}
	}
	if err := os.MkdirAll(work, 0o777); err != nil {
		return "", err
	}
	blob := filepath.Join(work, "package.tar.gz")
	var src io.ReadCloser
	if git {
		b, err := r.Git.FetchPackage(ctx, r.PackageURL, r.GitCommit)
		if err != nil { // RuntimeError, ValueError, OSError
			return "", updateErr("私有更新仓库读取失败，请检查授权、有效期并重新检查更新")
		}
		src = io.NopCloser(bytes.NewReader(b))
	} else {
		var err error
		if src, err = r.HTTP.Open(ctx, r.PackageURL, 120*time.Second); err != nil {
			return "", err
		}
	}
	h := sha256.New()
	f, err := os.OpenFile(blob, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o666)
	if err != nil {
		src.Close()
		return "", err
	}
	_, err = io.Copy(io.MultiWriter(h, f), src)
	src.Close()
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return "", err
	}
	if hex.EncodeToString(h.Sum(nil)) != sha {
		return "", updateErr("更新包 SHA-256 校验不通过，已拒绝")
	}
	stage := filepath.Join(work, "staging")
	if err := os.Mkdir(stage, 0o777); err != nil {
		return "", err
	}
	// tarfile.open(blob, "r:gz") itself is outside _safe_extract: a blob
	// that is not gzip is an unhandled error.
	probe, err := OpenGzipFile(blob)()
	if err != nil {
		return "", err
	}
	probe.Close()
	if err := SafeExtractRelease(OpenGzipFile(blob), stage); err != nil {
		return "", updateErr("更新包包含不安全内容或读取失败，已拒绝")
	}
	if fi, err := os.Stat(filepath.Join(stage, "platform", "app")); err != nil || !fi.IsDir() {
		return "", updateErr("更新包结构不对（缺 platform/app）")
	}
	return stage, nil
}

// ErrUpdateScriptMissing is update.apply's "缺少更新脚本" refusal: no pinned
// apply-update.sh is configured, it is not a regular file, or its sha256
// does not match (fail closed with Python's text).
var ErrUpdateScriptMissing = updateErr("缺少更新脚本 scripts/apply-update.sh")

// ApplyRequest is one apply-update.sh call:
// bash <script> <stage> <app_dir> <hot|cold> <backup_dir>.
type ApplyRequest struct {
	Script, Stage, AppDir, Mode, BackupDir string
	RestartCmd                             string // PLATFORM_RESTART_CMD for the script
}

// ApplyResult is the finished script.
type ApplyResult struct {
	ExitCode       int
	Stdout, Stderr string
}

// ApplyRunner runs the pinned script.
type ApplyRunner interface {
	// Script returns the verified script path (ErrUpdateScriptMissing when
	// it is absent or does not match its pin).
	Script() (string, error)
	Run(ctx context.Context, req ApplyRequest) (ApplyResult, error)
}

// PinnedApplyScript is the production ApplyRunner: a fixed script path plus
// sha256, re-verified before every run, executed by /bin/bash with the
// service's own privileges (the script's restart uses the existing
// PLATFORM_RESTART_CMD / sudo -n rule; nothing is added).
type PinnedApplyScript struct {
	Path, SHA256 string
	Bash         string        // default /bin/bash
	Timeout      time.Duration // default 600 s (update.apply)
}

func (p PinnedApplyScript) Script() (string, error) {
	if p.Path == "" || p.SHA256 == "" || !filepath.IsAbs(p.Path) {
		return "", ErrUpdateScriptMissing
	}
	fi, err := os.Lstat(p.Path)
	if err != nil || !fi.Mode().IsRegular() {
		return "", ErrUpdateScriptMissing
	}
	b, err := os.ReadFile(p.Path)
	if err != nil {
		return "", ErrUpdateScriptMissing
	}
	sum := sha256.Sum256(b)
	if hex.EncodeToString(sum[:]) != strings.ToLower(p.SHA256) {
		return "", ErrUpdateScriptMissing
	}
	return p.Path, nil
}

func (p PinnedApplyScript) Run(ctx context.Context, req ApplyRequest) (ApplyResult, error) {
	if _, err := p.Script(); err != nil {
		return ApplyResult{}, err
	}
	bash := p.Bash
	if bash == "" {
		bash = "/bin/bash"
	}
	timeout := p.Timeout
	if timeout <= 0 {
		timeout = 600 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := osexec.CommandContext(ctx, bash, req.Script, req.Stage, req.AppDir, req.Mode, req.BackupDir)
	env := []string{}
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "PLATFORM_RESTART_CMD=") {
			env = append(env, kv)
		}
	}
	cmd.Env = append(env, "PLATFORM_RESTART_CMD="+req.RestartCmd)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	res := ApplyResult{Stdout: out.String(), Stderr: errb.String()}
	if err != nil {
		var exitErr *osexec.ExitError
		if errors.As(err, &exitErr) && ctx.Err() == nil {
			res.ExitCode = exitErr.ExitCode()
			return res, nil
		}
		return res, err
	}
	return res, nil
}
