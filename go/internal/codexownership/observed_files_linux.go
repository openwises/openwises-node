//go:build linux

package codexownership

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"unicode/utf8"

	toml "github.com/pelletier/go-toml/v2"
	"openwises/platform/internal/gatewaybaseurl"
)

// FileContext comes from trusted account/OS assembly, not request JSON or a
// native response. Home is explicit: no home/CLI/account discovery occurs.
// UID zero is refused exactly as in the service entry; GID is an additional
// private-storage check. OwnerID is an existing service account identifier.
type FileContext struct {
	Home, Sysuser, OwnerID, PortalOrigin string
	UID, GID                             int
}

func (FileContext) String() string               { return "CodexFileContext(redacted)" }
func (v FileContext) GoString() string           { return v.String() }
func (FileContext) MarshalJSON() ([]byte, error) { return []byte(`{"type":"CodexFileContext"}`), nil }

// FileObservation cannot be constructed from booleans or native JSON. It is
// obtained only by reading fixed private paths. No hashes or credentials are
// exposed by formatting/serialization. It is not CLI/native verification.
type FileObservation struct {
	binding, marker []byte
	facts           Facts
	// altSurface: the surface digest including our own zero retry keys, for
	// markers sealed by builds that hashed them (pilot node v5, 2026-11-20).
	altSurface string
}

// retryNeutral drops OpenWises' own provider retry settings (value 0) from
// the sealed surface: they are ours, set by the launcher, never a user change.
func retryNeutral(p any) any {
	m, ok := p.(map[string]any)
	if !ok {
		return p
	}
	out := map[string]any{}
	for k, v := range m {
		if (k == "request_max_retries" || k == "stream_max_retries") && fmt.Sprint(v) == "0" {
			continue
		}
		out[k] = v
	}
	return out
}

func (FileObservation) String() string     { return "CodexFileObservation(redacted)" }
func (v FileObservation) GoString() string { return v.String() }
func (FileObservation) MarshalJSON() ([]byte, error) {
	return []byte(`{"type":"CodexFileObservation"}`), nil
}

const (
	legacyConfigPath   = ".codex/config.toml"
	legacyAuthPath     = ".codex/auth.json"
	legacyProviderPath = ".codex/openwises/provider.json"
	legacyLauncherPath = ".codex/openwises/launcher.py"
	legacyMarkerPath   = ".codex/openwises/managed.json"
	maxObservedFile    = 4 << 20
)

var sysuserPattern = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)

func validFileContext(c FileContext) (string, error) {
	if c.UID <= 0 || c.GID < 0 || !filepath.IsAbs(c.Home) || filepath.Clean(c.Home) != c.Home || c.Home == "/" || !sysuserPattern.MatchString(c.Sysuser) || c.OwnerID == "" {
		return "", ErrMarkerStorage
	}
	nonzero := false
	for _, r := range c.OwnerID {
		if r < '0' || r > '9' {
			return "", ErrMarkerStorage
		}
		nonzero = nonzero || r != '0'
	}
	if !nonzero {
		return "", ErrMarkerStorage
	}
	if strings.ContainsAny(c.PortalOrigin, "?#") {
		return "", ErrMarkerStorage
	}
	base, e := gatewaybaseurl.Normalize(c.PortalOrigin, false)
	if e != nil {
		return "", ErrMarkerStorage
	}
	origin := strings.TrimSuffix(base, "/v1")
	if c.PortalOrigin != origin && c.PortalOrigin != origin+"/" {
		return "", ErrMarkerStorage
	}
	return origin, nil
}
func storagePrivate(i os.FileInfo, c FileContext, dir bool) bool {
	s, ok := i.Sys().(*syscall.Stat_t)
	if !ok || int(s.Uid) != c.UID || int(s.Gid) != c.GID || i.Mode().Perm()&0077 != 0 {
		return false
	}
	if dir {
		return i.IsDir() && i.Mode()&os.ModeSymlink == 0
	}
	return i.Mode().IsRegular() && s.Nlink == 1
}

// Anchor from / without following any path component. Source parent policy
// permits root or target UID and refuses group/other-writable ancestors.
func openObservedHome(c FileContext) (*os.Root, error) {
	r, e := os.OpenRoot("/")
	if e != nil {
		return nil, ErrMarkerStorage
	}
	parts := strings.Split(strings.TrimPrefix(c.Home, "/"), "/")
	for n, p := range parts {
		i, e := r.Lstat(p)
		if e != nil {
			r.Close()
			return nil, ErrMarkerStorage
		}
		s, ok := i.Sys().(*syscall.Stat_t)
		if !ok || !i.IsDir() || i.Mode()&os.ModeSymlink != 0 || (int(s.Uid) != 0 && int(s.Uid) != c.UID) || i.Mode().Perm()&0022 != 0 {
			r.Close()
			return nil, ErrMarkerStorage
		}
		next, e := r.OpenRoot(p)
		r.Close()
		if e != nil {
			return nil, ErrMarkerStorage
		}
		r = next
		j, e := r.Stat(".")
		if e != nil || !os.SameFile(i, j) {
			r.Close()
			return nil, ErrMarkerStorage
		}
		if n == len(parts)-1 && (!storagePrivate(j, c, true) || j.Mode().Perm() != 0700) {
			r.Close()
			return nil, ErrMarkerStorage
		}
	}
	return r, nil
}
func observedDirectory(i os.FileInfo, c FileContext, private bool) bool {
	st, ok := i.Sys().(*syscall.Stat_t)
	return ok && i.IsDir() && i.Mode()&os.ModeSymlink == 0 && int(st.Uid) == c.UID && int(st.Gid) == c.GID && i.Mode().Perm()&0022 == 0 && (!private || i.Mode().Perm() == 0700)
}
func observedRead(root *os.Root, c FileContext, path string) ([]byte, bool, error) {
	parent := root
	var opened []*os.Root
	defer func() {
		for _, r := range opened {
			r.Close()
		}
	}()
	parts := strings.Split(path, "/")
	for n, p := range parts[:len(parts)-1] {
		privateDir := parts[0] == ".codex" && (n == 0 || (n == 1 && p == "openwises"))
		i, e := parent.Lstat(p)
		if os.IsNotExist(e) {
			return nil, false, nil
		}
		if e != nil || !observedDirectory(i, c, privateDir) {
			return nil, false, ErrMarkerStorage
		}
		next, e := parent.OpenRoot(p)
		if e != nil {
			return nil, false, ErrMarkerStorage
		}
		opened = append(opened, next)
		parent = next
		j, e := parent.Stat(".")
		if e != nil || !os.SameFile(i, j) || !observedDirectory(j, c, privateDir) {
			return nil, false, ErrMarkerStorage
		}
	}
	name := parts[len(parts)-1]
	i, e := parent.Lstat(name)
	if os.IsNotExist(e) {
		return nil, false, nil
	}
	if e != nil {
		return nil, false, ErrMarkerStorage
	}
	if path == legacyAuthPath {
		return nil, true, nil
	} // No credential content reads; even symlinks deny.
	if !storagePrivate(i, c, false) || i.Size() > maxObservedFile {
		return nil, false, ErrMarkerStorage
	}
	f, e := parent.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return nil, false, ErrMarkerStorage
	}
	defer f.Close()
	j, e := f.Stat()
	if e != nil || !os.SameFile(i, j) || !storagePrivate(j, c, false) {
		return nil, false, ErrMarkerStorage
	}
	raw, e := io.ReadAll(io.LimitReader(f, maxObservedFile+1))
	if e != nil || len(raw) > maxObservedFile {
		return nil, false, ErrMarkerStorage
	}
	k, e := f.Stat()
	if e != nil || k.Size() != j.Size() || k.ModTime() != j.ModTime() {
		return nil, false, ErrMarkerStorage
	}
	return raw, true, nil
}
func digestObserved(raw []byte) any {
	if raw == nil {
		return nil
	}
	h := sha256.Sum256(raw)
	return hex.EncodeToString(h[:])
}

// pythonJSON is json.dumps(sort_keys=True,separators=(',',':'),ensure_ascii=False)
// for the TOML managed surface. Unsupported TOML dates/nonfinite floats fail
// closed rather than minting a non-source-compatible marker.
func pythonJSON(v any) ([]byte, error) {
	var b bytes.Buffer
	var put func(any) error
	quote := func(s string) error {
		if !utf8.ValidString(s) {
			return ErrMarkerStorage
		}
		b.WriteByte('"')
		for _, r := range s {
			switch r {
			case '"', '\\':
				b.WriteByte('\\')
				b.WriteRune(r)
			case '\b':
				b.WriteString(`\b`)
			case '\f':
				b.WriteString(`\f`)
			case '\n':
				b.WriteString(`\n`)
			case '\r':
				b.WriteString(`\r`)
			case '\t':
				b.WriteString(`\t`)
			default:
				if r < 32 {
					b.WriteString(`\u`)
					b.WriteString("00")
					b.WriteString(hex.EncodeToString([]byte{byte(r)}))
				} else {
					b.WriteRune(r)
				}
			}
		}
		b.WriteByte('"')
		return nil
	}
	put = func(v any) error {
		switch x := v.(type) {
		case nil:
			b.WriteString("null")
		case string:
			return quote(x)
		case map[string]any:
			keys := make([]string, 0, len(x))
			for k := range x {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			b.WriteByte('{')
			for i, k := range keys {
				if i > 0 {
					b.WriteByte(',')
				}
				if e := quote(k); e != nil {
					return e
				}
				b.WriteByte(':')
				if e := put(x[k]); e != nil {
					return e
				}
			}
			b.WriteByte('}')
		case []any:
			b.WriteByte('[')
			for i, v := range x {
				if i > 0 {
					b.WriteByte(',')
				}
				if e := put(v); e != nil {
					return e
				}
			}
			b.WriteByte(']')
		case bool:
			if x {
				b.WriteString("true")
			} else {
				b.WriteString("false")
			}
		case int:
			b.WriteString(strconv.Itoa(x))
		case int64:
			b.WriteString(strconv.FormatInt(x, 10))
		default:
			return ErrMarkerStorage
		}
		return nil
	}
	if e := put(v); e != nil {
		return nil, e
	}
	return b.Bytes(), nil
}

// ObservePrivateFiles performs real fixed-path reads, including TOML decode,
// current surface/provider/launcher digests, current auth presence, exact
// source domain/owner/origin binding and extension setting conflict gates.
// It performs no writes, locking, CLI execution or native verification.
// The caller MUST hold its setup lock and keep the account/OS context trusted.
func ObservePrivateFiles(c FileContext) (FileObservation, error) {
	origin, e := validFileContext(c)
	if e != nil {
		return FileObservation{}, e
	}
	root, e := openObservedHome(c)
	if e != nil {
		return FileObservation{}, e
	}
	defer root.Close()
	if _, yes, e := observedRead(root, c, legacyAuthPath); e != nil {
		return FileObservation{}, e
	} else if yes {
		return FileObservation{}, ErrPersonalAuthRequiresReview
	}
	configRaw, _, e := observedRead(root, c, legacyConfigPath)
	if e != nil {
		return FileObservation{}, e
	}
	config := map[string]any{}
	if toml.Unmarshal(configRaw, &config) != nil {
		return FileObservation{}, ErrMarkerStorage
	}
	if store, ok := config["cli_auth_credentials_store"]; ok && store != "file" {
		return FileObservation{}, ErrPersonalAuthRequiresReview
	}
	providers := map[string]any{}
	if v, ok := config["model_providers"]; ok {
		var good bool
		providers, good = v.(map[string]any)
		if !good {
			return FileObservation{}, ErrMarkerStorage
		}
	}
	surface, e := pythonJSON(map[string]any{"model": config["model"], "model_provider": config["model_provider"], "provider": retryNeutral(providers["openwises"])})
	if e != nil {
		return FileObservation{}, e
	}
	rawSurface, e := pythonJSON(map[string]any{"model": config["model"], "model_provider": config["model_provider"], "provider": providers["openwises"]})
	if e != nil {
		return FileObservation{}, e
	}
	alt := ""
	if string(rawSurface) != string(surface) {
		alt, _ = digestObserved(rawSurface).(string)
	}
	for _, path := range []string{".local/share/code-server/User/settings.json", ".local/share/code-server/Machine/settings.json"} {
		raw, yes, e := observedRead(root, c, path)
		if e != nil {
			return FileObservation{}, e
		}
		if !yes {
			continue
		}
		obj, ok := strictObject(raw)
		if !ok {
			return FileObservation{}, ErrMarkerStorage
		}
		if v, ok := obj["chatgpt.cliExecutable"]; ok && !isNull(v) {
			var s string
			if json.Unmarshal(v, &s) != nil || (s != "" && s != filepath.Join(c.Home, legacyLauncherPath)) {
				return FileObservation{}, ErrCustomConfigurationRequiresReview
			}
		}
	}
	provider, _, e := observedRead(root, c, legacyProviderPath)
	if e != nil {
		return FileObservation{}, e
	}
	launcher, _, e := observedRead(root, c, legacyLauncherPath)
	if e != nil {
		return FileObservation{}, e
	}
	marker, _, e := observedRead(root, c, legacyMarkerPath)
	if e != nil {
		return FileObservation{}, e
	}
	binding, e := pythonJSON(map[string]any{"purpose": LegacyMarkerPurpose, "uid": c.UID, "sysuser": c.Sysuser, "owner_id": c.OwnerID, "portal_origin": origin, "surface_sha256": digestObserved(surface), "provider_sha256": digestObserved(provider), "launcher_sha256": digestObserved(launcher)})
	if e != nil {
		return FileObservation{}, e
	}
	factsConfig, e := json.Marshal(config)
	if e != nil {
		return FileObservation{}, ErrMarkerStorage
	}
	return FileObservation{binding: binding, marker: marker, altSurface: alt, facts: Facts{Config: factsConfig, MarkerPresent: len(marker) > 0, ProviderFilePresent: provider != nil, LauncherFilePresent: launcher != nil}}, nil
}
