//go:build linux

package ide

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"regexp"
	"syscall"
	"time"
)

// IDE settings migration (2026-11-11): code-server settings.json is written
// with the defaults only when it is missing, so IDEs created before the
// paste/drop defaults (acdadab) lack them. MigrateIDESettings appends the
// missing keys to an existing user settings file, once:
//
//   - only keys that are absent are added; every existing byte of the file
//     stays as it is (the new pairs are inserted before the closing brace),
//     so no other key, value, order or formatting changes;
//   - a file that is not a plain JSON object (comments, trailing commas,
//     anything else) is left alone and reported;
//   - before a change the file is copied to settings.json.openwises-bak-
//     <UTC time> (owner and mode kept), then replaced atomically;
//   - a second run finds nothing to add and writes nothing.
//
// Paths are walked from the account's home with O_NOFOLLOW, and every
// directory and the file must belong to the account and not be group or
// world writable, as for provisioning (run as root).

// SettingsMigrationKeys are the keys added by the paste/drop change, in
// insertion order, with their exact JSON values.
var SettingsMigrationKeys = [][2]string{
	{"editor.pasteAs.enabled", "true"},
	{"editor.dropIntoEditor.enabled", "true"},
	{"markdown.editor.filePaste.enabled", `"always"`},
	{"markdown.editor.drop.enabled", `"always"`},
	{"markdown.editor.filePaste.copyIntoWorkspace", `"mediaFiles"`},
	{"markdown.editor.drop.copyIntoWorkspace", `"mediaFiles"`},
	{"markdown.copyFiles.destination", `{"**/*": "images/"}`},
	{"explorer.confirmPasteNative", "false"},
	// Claude's start mode (2026-11-21: acceptEdits, was "default"; never
	// auto, which cannot run through the gateway); the user can still switch.
	{"claudeCode.initialPermissionMode", `"acceptEdits"`},
	// 2026-11-14: the file list always shows its title buttons (上传 / 下载
	// from the startup extension, new file, new folder), not only on hover.
	{"workbench.view.alwaysShowHeaderActions", "true"},
	// 1.0.15 (browser IDE like the Desktop): no minimap, more room for the
	// editor; right click copies a terminal selection or pastes; multi-line
	// pastes go in without a dialog. The activity bar stays (owner 11-22).
	{"editor.minimap.enabled", "false"},
	{"terminal.integrated.rightClickBehavior", `"copyPaste"`},
	{"terminal.integrated.enableMultiLinePasteWarning", `"never"`},
}

// SettingsUpgradedKeys: key, new value, then the old node-written values it
// replaces (a user's other choice is kept).
var SettingsUpgradedKeys = [][]string{
	{"claudeCode.initialPermissionMode", `"acceptEdits"`, `"default"`, `"auto"`},
}

// SettingsForcedKeys must hold exactly these values; an existing different
// value is replaced in place (owner 2026-11-20: the node pins its IDE
// extensions, code-server's own auto-update replaced the pinned Claude Code).
var SettingsForcedKeys = [][2]string{
	{"extensions.autoUpdate", "false"},
	{"extensions.autoCheckUpdates", "false"},
}

// replaceSettings rewrites the scalar value of each pair's key in place.
func replaceSettings(raw []byte, pairs [][2]string) []byte {
	for _, kv := range pairs {
		k, _ := json.Marshal(kv[0])
		re := regexp.MustCompile(`(` + regexp.QuoteMeta(string(k)) + `\s*:\s*)(true|false|null|-?[0-9][0-9.eE+-]*|"(?:[^"\\]|\\.)*")`)
		raw = re.ReplaceAll(raw, []byte("${1}"+kv[1]))
	}
	return raw
}

// SettingsMigration is one account's outcome.
type SettingsMigration struct {
	Status string   // added | unchanged | no_settings | not_plain_json
	Added  []string // keys added (Status added)
	Backup string   // backup file name (Status added)
}

const settingsMaxBytes = 1 << 20

// ErrSettingsUnsafe is a path or file that fails the ownership checks.
var ErrSettingsUnsafe = errors.New("ide: settings path is not the account's own private file")

func openOwnedDir(parent int, name string, home ManagedHome) (*os.File, error) {
	fd, e := syscall.Openat(parent, name, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if e != nil {
		return nil, e
	}
	f := os.NewFile(uintptr(fd), "ide-settings-dir")
	info, e := f.Stat()
	if e != nil {
		f.Close()
		return nil, e
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) != home.UID || !info.IsDir() || info.Mode().Perm()&0022 != 0 {
		f.Close()
		return nil, ErrSettingsUnsafe
	}
	return f, nil
}

// missingSettings returns the migration keys absent from raw, or ok=false
// when raw is not a plain JSON object.
func missingSettings(raw []byte) (missing, replace [][2]string, ok bool) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var obj map[string]json.RawMessage
	if dec.Decode(&obj) != nil || obj == nil {
		return nil, nil, false
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, nil, false
	}
	for _, kv := range SettingsMigrationKeys {
		if _, present := obj[kv[0]]; !present {
			missing = append(missing, kv)
		}
	}
	// The node's earlier default ("default") or auto becomes acceptEdits; any
	// other value is the user's own choice and stays.
	for _, kv := range SettingsUpgradedKeys {
		if v, present := obj[kv[0]]; present {
			cur := string(bytes.TrimSpace(v))
			for _, old := range kv[2:] {
				if cur == old {
					replace = append(replace, [2]string{kv[0], kv[1]})
				}
			}
		}
	}
	for _, kv := range SettingsForcedKeys {
		v, present := obj[kv[0]]
		if !present {
			missing = append(missing, kv)
		} else if string(bytes.TrimSpace(v)) != kv[1] {
			replace = append(replace, kv)
		}
	}
	return missing, replace, true
}

// appendSettings inserts the pairs before the object's closing brace,
// keeping every existing byte.
func appendSettings(raw []byte, pairs [][2]string) []byte {
	end := bytes.LastIndexByte(raw, '}')
	body := bytes.TrimRight(raw[:end], " \t\r\n")
	empty := bytes.HasSuffix(body, []byte("{"))
	var b bytes.Buffer
	b.Write(body)
	for i, kv := range pairs {
		if i > 0 || !empty {
			b.WriteByte(',')
		}
		k, _ := json.Marshal(kv[0])
		b.WriteString("\n    ")
		b.Write(k)
		b.WriteString(": ")
		b.WriteString(kv[1])
	}
	b.WriteString("\n")
	b.Write(raw[end:])
	return b.Bytes()
}

func writeAt(dir *os.File, name string, data []byte, home ManagedHome, mode os.FileMode) error {
	flags := syscall.O_CREAT | syscall.O_WRONLY | syscall.O_NOFOLLOW | syscall.O_CLOEXEC | syscall.O_EXCL
	fd, e := syscall.Openat(int(dir.Fd()), name, flags, uint32(mode.Perm()))
	if e != nil {
		return e
	}
	f := os.NewFile(uintptr(fd), "ide-settings-write")
	defer f.Close()
	if e = f.Chown(home.UID, home.GID); e != nil {
		return e
	}
	if e = f.Chmod(mode.Perm()); e != nil {
		return e
	}
	if _, e = f.Write(data); e != nil {
		return e
	}
	return f.Sync()
}

// MigrateIDESettings applies the settings migration to one account (see
// above). dryRun reports what would change without writing.
func MigrateIDESettings(home ManagedHome, now time.Time, dryRun bool) (SettingsMigration, error) {
	fd, e := syscall.Open(home.Path, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if e != nil {
		return SettingsMigration{}, e
	}
	dir := os.NewFile(uintptr(fd), "ide-home")
	defer func() { dir.Close() }()
	if info, e := dir.Stat(); e != nil || !ownPasswordPrivate(info, home, true) {
		return SettingsMigration{}, ErrSettingsUnsafe
	}
	for _, part := range []string{".local", "share", "code-server", "User"} {
		next, e := openOwnedDir(int(dir.Fd()), part, home)
		if errors.Is(e, syscall.ENOENT) {
			return SettingsMigration{Status: "no_settings"}, nil
		}
		if e != nil {
			return SettingsMigration{}, e
		}
		dir.Close()
		dir = next
	}
	sfd, e := syscall.Openat(int(dir.Fd()), "settings.json", syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if errors.Is(e, syscall.ENOENT) {
		return SettingsMigration{Status: "no_settings"}, nil
	}
	if e != nil {
		return SettingsMigration{}, e
	}
	sf := os.NewFile(uintptr(sfd), "ide-settings")
	info, e := sf.Stat()
	if e != nil {
		sf.Close()
		return SettingsMigration{}, e
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() || st.Nlink != 1 || int(st.Uid) != home.UID || info.Mode().Perm()&0022 != 0 || info.Size() > settingsMaxBytes {
		sf.Close()
		return SettingsMigration{}, ErrSettingsUnsafe
	}
	raw, e := io.ReadAll(io.LimitReader(sf, settingsMaxBytes+1))
	sf.Close()
	if e != nil {
		return SettingsMigration{}, e
	}
	missing, replace, plain := missingSettings(raw)
	if !plain {
		return SettingsMigration{Status: "not_plain_json"}, nil
	}
	if len(missing) == 0 && len(replace) == 0 {
		return SettingsMigration{Status: "unchanged"}, nil
	}
	out := SettingsMigration{Status: "added", Backup: "settings.json.openwises-bak-" + now.UTC().Format("20060102T150405Z")}
	for _, kv := range append(append([][2]string{}, missing...), replace...) {
		out.Added = append(out.Added, kv[0])
	}
	if dryRun {
		return out, nil
	}
	mode := info.Mode().Perm()
	if e = writeAt(dir, out.Backup, raw, home, mode); e != nil {
		return SettingsMigration{}, e
	}
	var nonce [8]byte
	if _, e = rand.Read(nonce[:]); e != nil {
		return SettingsMigration{}, e
	}
	temp := ".openwises-settings-" + hex.EncodeToString(nonce[:])
	if e = writeAt(dir, temp, appendSettings(replaceSettings(raw, replace), missing), home, mode); e != nil {
		syscall.Unlinkat(int(dir.Fd()), temp)
		return SettingsMigration{}, e
	}
	if e = syscall.Renameat(int(dir.Fd()), temp, int(dir.Fd()), "settings.json"); e != nil {
		syscall.Unlinkat(int(dir.Fd()), temp)
		return SettingsMigration{}, e
	}
	_ = dir.Sync()
	return out, nil
}
