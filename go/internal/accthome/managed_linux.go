//go:build linux

package accthome

// managed_linux.go — the node-managed files of a seat home. They belong to
// ONE seat (its Desktop key, its gateway key) and never follow the account:
// at a seat change they are taken out of the account home and the incoming
// seat's own are put in. Values are never logged or returned to the web.

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"syscall"
)

// The gateway block markers of ~/.profile (runtimes.LegacyGatewayBlock*;
// a test keeps them equal).
const (
	gatewayBlockPrefix = "# --- gateway platform"
	gatewayBlockEnd    = "# --- end gateway platform ---"
)

// settingsEnvKeys are the gateway values of ~/.claude/settings.json "env".
var settingsEnvKeys = []string{"ANTHROPIC_BASE_URL", "ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN"}

// seatFiles are whole files that carry one seat's key: swapped like
// authorized_keys (the Codex gateway provider and its marker).
var seatFiles = []string{".codex/openwises/provider.json", ".codex/openwises/managed.json"}

// seedFiles are node-written files that are not seat specific: the account
// home gets the incoming seat's copy only when it has none (an account home
// that began before the node wrote them).
var seedFiles = []string{".claude/settings.json", ".codex/config.toml", ".codex/openwises/launcher.py", ".local/bin/claude", ".local/bin/codex"}

const (
	maxManagedBytes = 1 << 20
	maxSeedBytes    = 16 << 20
)

type fileCopy struct {
	data []byte
	perm os.FileMode
}

type managed struct {
	authorizedKeys []byte              // nil = none
	gatewayBlock   []byte              // nil = none (lines, with the markers)
	settingsEnv    map[string]string   // gateway values present in settings.json
	seat           map[string]fileCopy // seatFiles present
	seed           map[string]fileCopy // seedFiles present
}

func (managed) String() string { return "accthome.managed(redacted)" }

func readSmall(root *os.Root, name string) ([]byte, os.FileMode, bool) {
	info, e := root.Lstat(name)
	if e != nil || !info.Mode().IsRegular() || info.Size() > maxManagedBytes {
		return nil, 0, false
	}
	raw, e := root.ReadFile(name)
	if e != nil {
		return nil, 0, false
	}
	return raw, info.Mode().Perm(), true
}

// splitGatewayBlock returns the text without the managed block, and the block.
func splitGatewayBlock(raw []byte) (rest, block []byte) {
	lines := bytes.SplitAfter(raw, []byte("\n"))
	in := false
	for _, l := range lines {
		t := strings.TrimRight(string(l), "\r\n")
		switch {
		case !in && strings.HasPrefix(t, gatewayBlockPrefix) && t != gatewayBlockEnd:
			in = true
			block = append(block, l...)
		case in:
			block = append(block, l...)
			if t == gatewayBlockEnd {
				in = false
			}
		default:
			rest = append(rest, l...)
		}
	}
	if in || !bytes.Contains(block, []byte(gatewayBlockEnd)) {
		return raw, nil // no complete block: nothing is cut
	}
	return rest, block
}

func readManaged(home string) managed {
	var m managed
	root, e := os.OpenRoot(home)
	if e != nil {
		return m
	}
	defer root.Close()
	if raw, _, ok := readSmall(root, ".ssh/authorized_keys"); ok {
		m.authorizedKeys = raw
	}
	if raw, _, ok := readSmall(root, ".profile"); ok {
		_, m.gatewayBlock = splitGatewayBlock(raw)
	}
	for _, name := range seatFiles {
		if raw, perm, ok := readSmall(root, name); ok {
			if m.seat == nil {
				m.seat = map[string]fileCopy{}
			}
			m.seat[name] = fileCopy{raw, perm}
		}
	}
	for _, name := range seedFiles {
		info, e := root.Lstat(name)
		if e != nil || !info.Mode().IsRegular() || info.Size() > maxSeedBytes {
			continue
		}
		if raw, e := root.ReadFile(name); e == nil {
			if m.seed == nil {
				m.seed = map[string]fileCopy{}
			}
			m.seed[name] = fileCopy{raw, info.Mode().Perm()}
		}
	}
	if raw, _, ok := readSmall(root, ".claude/settings.json"); ok {
		var doc map[string]any
		if json.Unmarshal(raw, &doc) == nil {
			if env, ok := doc["env"].(map[string]any); ok {
				for _, k := range settingsEnvKeys {
					if v, ok := env[k].(string); ok {
						if m.settingsEnv == nil {
							m.settingsEnv = map[string]string{}
						}
						m.settingsEnv[k] = v
					}
				}
			}
		}
	}
	return m
}

// ensureDirs makes every directory of name's path inside root.
func ensureDirs(root *os.Root, name string, uid, gid int) error {
	dir := ""
	parts := strings.Split(name, "/")
	for _, part := range parts[:len(parts)-1] {
		if dir != "" {
			dir += "/"
		}
		dir += part
		if e := ensureDir(root, dir, uid, gid); e != nil {
			return e
		}
	}
	return nil
}

func ensureDir(root *os.Root, name string, uid, gid int) error {
	info, e := root.Lstat(name)
	if errors.Is(e, os.ErrNotExist) {
		if e = root.Mkdir(name, 0700); e != nil {
			return e
		}
		return root.Lchown(name, uid, gid)
	}
	if e != nil {
		return e
	}
	if !info.IsDir() {
		return ErrUnsafe
	}
	return nil
}

// writeManaged makes home carry exactly m: what m lacks is removed (the
// previous seat's key must not stay), the rest of each file is kept.
func writeManaged(home string, m managed, uid, gid int) error {
	root, e := os.OpenRoot(home)
	if e != nil {
		return e
	}
	defer root.Close()
	// ~/.ssh/authorized_keys: the whole file is the node's
	if m.authorizedKeys != nil {
		if e = ensureDir(root, ".ssh", uid, gid); e != nil {
			return e
		}
		if info, e := root.Lstat(".ssh/authorized_keys"); e == nil && !info.Mode().IsRegular() {
			if e = root.Remove(".ssh/authorized_keys"); e != nil {
				return e
			}
		}
		if e = writeOwned(root, ".ssh/authorized_keys", m.authorizedKeys, 0600, uid, gid); e != nil {
			return e
		}
	} else if e = root.Remove(".ssh/authorized_keys"); e != nil && !errors.Is(e, os.ErrNotExist) && !errors.Is(e, syscall.ENOTDIR) {
		return e
	}
	// whole files with the seat's key
	for _, name := range seatFiles {
		if fc, has := m.seat[name]; has {
			if e = ensureDirs(root, name, uid, gid); e != nil {
				return e
			}
			if info, e := root.Lstat(name); e == nil && !info.Mode().IsRegular() {
				if e = root.Remove(name); e != nil {
					return e
				}
			}
			if e = writeOwned(root, name, fc.data, fc.perm, uid, gid); e != nil {
				return e
			}
		} else if e = root.Remove(name); e != nil && !errors.Is(e, os.ErrNotExist) && !errors.Is(e, syscall.ENOTDIR) {
			return e
		}
	}
	// node-written files the home has none of yet
	for _, name := range seedFiles {
		fc, has := m.seed[name]
		if !has {
			continue
		}
		if _, e := root.Lstat(name); e == nil || !errors.Is(e, os.ErrNotExist) {
			continue
		}
		if ensureDirs(root, name, uid, gid) == nil {
			_ = writeOwned(root, name, fc.data, fc.perm, uid, gid)
		}
	}
	// ~/.profile: only the managed block
	raw, perm, ok := readSmall(root, ".profile")
	if _, e := root.Lstat(".profile"); e == nil && !ok {
		return ErrUnsafe // not a small regular file: the old key cannot be cut out
	}
	if !ok {
		perm = 0600
	}
	rest, old := splitGatewayBlock(raw)
	if !bytes.Equal(old, m.gatewayBlock) {
		out := append([]byte{}, rest...)
		if m.gatewayBlock != nil {
			if len(out) > 0 && out[len(out)-1] != '\n' {
				out = append(out, '\n')
			}
			out = append(out, m.gatewayBlock...)
		}
		if e = writeOwned(root, ".profile", out, perm, uid, gid); e != nil {
			return e
		}
	}
	// ~/.claude/settings.json: only the gateway values of "env"
	raw, perm, ok = readSmall(root, ".claude/settings.json")
	if _, e := root.Lstat(".claude/settings.json"); e == nil && !ok {
		return ErrUnsafe
	}
	doc := map[string]any{}
	if ok && len(bytes.TrimSpace(raw)) > 0 {
		if json.Unmarshal(raw, &doc) != nil {
			if m.settingsEnv == nil {
				return nil // not JSON and nothing to put in: left alone
			}
			return ErrUnsafe
		}
	}
	env, _ := doc["env"].(map[string]any)
	changed := false
	for _, k := range settingsEnvKeys {
		want, has := m.settingsEnv[k]
		cur, curHas := env[k].(string)
		switch {
		case has && (!curHas || cur != want):
			if env == nil {
				env = map[string]any{}
			}
			env[k] = want
			changed = true
		case !has:
			if _, any := env[k]; any {
				delete(env, k)
				changed = true
			}
		}
	}
	if !changed {
		return nil
	}
	if env != nil {
		doc["env"] = env
	}
	out, e := json.MarshalIndent(doc, "", "  ")
	if e != nil {
		return e
	}
	if !ok {
		perm = 0600
		if e = ensureDir(root, ".claude", uid, gid); e != nil {
			return e
		}
	}
	return writeOwned(root, ".claude/settings.json", append(out, '\n'), perm, uid, gid)
}
