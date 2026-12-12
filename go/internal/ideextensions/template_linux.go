//go:build linux

package ideextensions

// Extension template (1.0.13). The node builds the default extensions once
// (deploy/node/openwises-ide-template-build, root-owned under
// TemplateRoot); a seat with no extensions yet starts from a copy of it
// (~2 s instead of ~190 s of Open VSX downloads). Everything after the copy
// is unchanged: the pinned Claude Code / Codex checks, the startup
// extension, the common and Remote-SSH steps install whatever the copy
// lacks. Any doubt (no template, another code-server, not root-owned, a
// failed copy) skips the copy and the seat installs as before.

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"
)

// TemplateRoot holds current -> build-<UTC>/{extensions,template.json}.
var TemplateRoot = "/var/lib/openwises-ide-template"

// templateCopyTimeout bounds the copy; a slower disk falls back to installing.
var templateCopyTimeout = 120 * time.Second

const maxTemplateManifest = 64 << 10

// rootOwnedDir reports a root-owned directory nobody else can write.
func rootOwnedDir(path string) bool {
	info, e := os.Lstat(path)
	if e != nil || !info.IsDir() {
		return false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && st.Uid == 0 && st.Mode&0o022 == 0
}

// templateSource is the checked template extensions directory for the
// given code-server digest, "" when there is none to use.
func templateSource(codeServerSHA256 string) string {
	if !validInstallDigest(codeServerSHA256) || !rootOwnedDir(TemplateRoot) {
		return ""
	}
	link := filepath.Join(TemplateRoot, "current")
	target, e := os.Readlink(link)
	if e != nil || filepath.IsAbs(target) || filepath.Base(target) != target {
		return ""
	}
	build := filepath.Join(TemplateRoot, target)
	ext := filepath.Join(build, "extensions")
	if !rootOwnedDir(build) || !rootOwnedDir(ext) {
		return ""
	}
	f, e := os.OpenFile(filepath.Join(build, "template.json"), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return ""
	}
	defer f.Close()
	info, e := f.Stat()
	if e != nil || !info.Mode().IsRegular() || info.Size() > maxTemplateManifest {
		return ""
	}
	if st, ok := info.Sys().(*syscall.Stat_t); !ok || st.Uid != 0 || st.Mode&0o022 != 0 {
		return ""
	}
	raw, e := io.ReadAll(io.LimitReader(f, maxTemplateManifest+1))
	var m struct {
		CodeServer string `json:"code_server_sha256"`
	}
	if e != nil || json.Unmarshal(raw, &m) != nil || m.CodeServer != codeServerSHA256 {
		return ""
	}
	return ext
}

// freshExtensions reports whether the seat has no extensions yet (the
// directory is missing or empty).
func freshExtensions(dir string) bool {
	info, e := os.Lstat(dir)
	if os.IsNotExist(e) {
		return true
	}
	if e != nil || !info.IsDir() {
		return false
	}
	f, e := os.Open(dir)
	if e != nil {
		return false
	}
	defer f.Close()
	names, e := f.Readdirnames(1)
	return e == io.EOF && len(names) == 0
}

// seedFromTemplate copies the template into a fresh seat's extensions
// directory (as the seat user: the copy is the user's own) and points the
// registry at the copy. It reports whether the copy is in place; on false
// nothing was changed.
func seedFromTemplate(ctx context.Context, home, codeServerSHA256 string) bool {
	dest := filepath.Join(home, ".local/share/code-server/extensions")
	if !freshExtensions(dest) {
		return false
	}
	src := templateSource(codeServerSHA256)
	if src == "" {
		return false
	}
	parent := filepath.Dir(dest)
	if os.MkdirAll(parent, 0o755) != nil {
		return false
	}
	var nonce [8]byte
	if _, e := rand.Read(nonce[:]); e != nil {
		return false
	}
	tmp := filepath.Join(parent, ".openwises-template-"+hex.EncodeToString(nonce[:]))
	ok := false
	defer func() {
		if !ok {
			_ = os.RemoveAll(tmp)
		}
	}()
	if os.Mkdir(tmp, 0o755) != nil {
		return false
	}
	c, cancel := context.WithTimeout(ctx, templateCopyTimeout)
	defer cancel()
	cmd := exec.CommandContext(c, "/bin/cp", "-R", "--no-dereference", "--preserve=mode,timestamps", "--reflink=auto", "--", src+"/.", tmp)
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LANG=C.UTF-8"}
	cmd.Stdout, cmd.Stderr = io.Discard, io.Discard
	if cmd.Run() != nil {
		return false
	}
	// The registry names the template's own paths: point them at the copy.
	registry := filepath.Join(tmp, "extensions.json")
	raw, e := os.ReadFile(registry)
	if e != nil || len(raw) > maxRegistryBytes {
		return false
	}
	fixed := bytes.ReplaceAll(raw, []byte(src+"/"), []byte(dest+"/"))
	if bytes.Contains(fixed, []byte(TemplateRoot)) {
		return false
	}
	if os.Remove(registry) != nil || os.WriteFile(registry, fixed, 0o644) != nil {
		return false
	}
	if e := os.Remove(dest); e != nil && !os.IsNotExist(e) {
		return false
	}
	if os.Rename(tmp, dest) != nil {
		return false
	}
	ok = true
	return true
}
