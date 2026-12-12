package ops

import (
	"bytes"
	"context"
	"errors"
	"os"
	osexec "os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"openwises/platform/internal/legacybrand"
)

// Port of platform/app/git_updates.py: opt-in transport for the existing
// feed/package format in a private Git repository. It uses an
// operator-configured, already authenticated ordinary clone; it never
// provisions keys, checks out files, or falls back to cached access after a
// failed remote fetch.

// GitPackagePrefix marks a package_url served from the private clone.
const GitPackagePrefix = "git+repo:"

// UpdateLockName is the lock file inside <clone>/.git; the update never
// runs git while another process holds it. LegacyUpdateLockName is the
// lock older releases (and the Python updater) take: it is held too, always
// after UpdateLockName, until phase C drops it.
const (
	UpdateLockName       = "openwises-update.lock"
	LegacyUpdateLockName = legacybrand.UpdateLockName
)

// GitError is git_updates' RuntimeError / ValueError text (the update
// check stores and shows str(e)).
type GitError struct{ Msg string }

func (e *GitError) Error() string { return e.Msg }

func gitErr(msg string) error { return &GitError{msg} }

var (
	errGitAccess    = "Private update repository access failed; check authorization or expiry"
	errGitOperation = "Private update repository operation failed"
)

// GitPackagePath mirrors git_updates.package_path.
func GitPackagePath(u string) (string, error) {
	if !strings.HasPrefix(u, GitPackagePrefix) {
		return "", gitErr("Not a private repository package")
	}
	p := u[len(GitPackagePrefix):]
	parts, _ := purePosixParts(p)
	bad := p == "" || strings.HasPrefix(p, "/") || strings.ContainsRune(p, '\\') || strings.ContainsRune(p, ':') ||
		len(parts) == 0 || parts[0] != "releases" || !strings.HasSuffix(p, ".tar.gz") || strings.ContainsAny(p, "\r\n\x00")
	for _, x := range parts {
		if x == ".." {
			bad = true
		}
	}
	if bad {
		return "", gitErr("Invalid repository package path")
	}
	return p, nil
}

// GitRunner runs `git -C <repo> -c core.hooksPath=/dev/null -c
// protocol.ext.allow=never -c protocol.file.allow=never <args...>` and
// returns stdout. Errors must be *GitError with Python's texts.
type GitRunner interface {
	Git(ctx context.Context, repo string, args ...string) ([]byte, error)
}

// ExecGit is the production GitRunner: a fixed git binary, no terminal
// prompt, 120 s per call, the service's own privileges.
type ExecGit struct {
	Bin string // default /usr/bin/git
}

func (g ExecGit) Git(ctx context.Context, repo string, args ...string) ([]byte, error) {
	bin := g.Bin
	if bin == "" {
		bin = "/usr/bin/git"
	}
	ctx, cancel := context.WithTimeout(ctx, 120*time.Second)
	defer cancel()
	argv := append([]string{"-C", repo, "-c", "core.hooksPath=/dev/null", "-c", "protocol.ext.allow=never",
		"-c", "protocol.file.allow=never"}, args...)
	cmd := osexec.CommandContext(ctx, bin, argv...)
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = new(bytes.Buffer) // may contain credential-bearing URLs; never surfaced
	err := cmd.Run()
	if err != nil {
		var exitErr *osexec.ExitError
		if errors.As(err, &exitErr) && ctx.Err() == nil {
			return nil, gitErr(errGitAccess)
		}
		return nil, gitErr(errGitOperation)
	}
	return out.Bytes(), nil
}

// GitUpdates reads the feed and packages from the private clone named by
// PLATFORM_UPDATE_GIT_DIR.
type GitUpdates struct {
	RepoDir string // raw PLATFORM_UPDATE_GIT_DIR (stripped)
	Git     GitRunner
}

func (g GitUpdates) withRepo(ctx context.Context, fn func(repo, revision string) ([]byte, error)) ([]byte, error) {
	if g.RepoDir == "" {
		return nil, gitErr("Private update repository is not configured")
	}
	if g.Git == nil {
		return nil, gitErr(errGitOperation)
	}
	repo, err := filepath.Abs(g.RepoDir)
	if err != nil {
		return nil, err
	}
	if r, err := filepath.EvalSymlinks(repo); err == nil {
		repo = r
	}
	gitdir := filepath.Join(repo, ".git")
	if fi, err := os.Lstat(gitdir); err != nil || !fi.IsDir() {
		return nil, gitErr("Expected a dedicated private update clone")
	}
	for _, name := range []string{UpdateLockName, LegacyUpdateLockName} {
		fd, err := syscall.Open(filepath.Join(gitdir, name), syscall.O_CREAT|syscall.O_RDWR|noFollow|syscall.O_CLOEXEC, 0o600)
		if err != nil {
			return nil, err
		}
		defer syscall.Close(fd)
		if err := syscall.Flock(fd, syscall.LOCK_EX); err != nil {
			return nil, err
		}
	}
	// Fresh remote authorization is required even when objects exist locally.
	if _, err := g.Git.Git(ctx, repo, "fetch", "--no-tags", "origin", "refs/heads/main"); err != nil {
		return nil, err
	}
	rev, err := g.Git.Git(ctx, repo, "rev-parse", "--verify", "FETCH_HEAD^{commit}")
	if err != nil {
		return nil, err
	}
	return fn(repo, strings.TrimSpace(string(rev)))
}

// ReadManifest returns releases/latest.json at the freshly fetched main and
// its commit (fetch_feed before its JSON checks; at most 1 MiB).
func (g GitUpdates) ReadManifest(ctx context.Context) (raw []byte, revision string, err error) {
	raw, err = g.withRepo(ctx, func(repo, rev string) ([]byte, error) {
		revision = rev
		b, err := g.Git.Git(ctx, repo, "show", rev+":releases/latest.json")
		if err != nil {
			return nil, err
		}
		if len(b) > 1024*1024 {
			return nil, gitErr("Private update manifest is too large")
		}
		return b, nil
	})
	return raw, revision, err
}

var gitCommitRE = regexp.MustCompile(`^[0-9a-f]{40,64}$`)

// FetchPackage mirrors git_updates.fetch_package: the package at the pinned
// commit, which must be an ancestor of the freshly fetched main.
func (g GitUpdates) FetchPackage(ctx context.Context, packageURL, commit string) ([]byte, error) {
	p, err := GitPackagePath(packageURL)
	if err != nil {
		return nil, err
	}
	if !gitCommitRE.MatchString(commit) {
		return nil, gitErr("Private update manifest lacks a pinned commit")
	}
	return g.withRepo(ctx, func(repo, current string) ([]byte, error) {
		// Cached metadata cannot select a commit outside the authorized history.
		if _, err := g.Git.Git(ctx, repo, "merge-base", "--is-ancestor", commit, current); err != nil {
			return nil, err
		}
		return g.Git.Git(ctx, repo, "show", commit+":"+p)
	})
}
