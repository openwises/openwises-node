//go:build linux

package ide

// code-server UI language per account (owner 2026-11-14): argv.json
// "locale" follows the account language at provision, at every service
// job start and through ide-settings-migrate -locale. Only the locale key
// changes; other keys stay; a file that is not a plain JSON object (for
// example with comments) is left alone. Run as root, files stay the
// account's own (same checks as MigrateIDESettings).

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"syscall"
)

// ApplyCodeServerLocale sets argv.json "locale" for home; it reports
// whether the file changed.
func ApplyCodeServerLocale(home ManagedHome, locale string) (bool, error) {
	if locale != "zh-cn" && locale != "en" {
		return false, errors.New("ide: unsupported locale")
	}
	fd, e := syscall.Open(home.Path, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if e != nil {
		return false, e
	}
	dir := os.NewFile(uintptr(fd), "ide-home")
	defer func() { dir.Close() }()
	if info, e := dir.Stat(); e != nil || !ownPasswordPrivate(info, home, true) {
		return false, ErrSettingsUnsafe
	}
	// VS Code reads argv.json from its app settings home: <user-data-dir>/User
	// (code-server 4.141 / Code 1.141: argvResource = appSettingsHome/argv.json).
	for _, part := range []string{".local", "share", "code-server", "User"} {
		next, e := openOwnedDir(int(dir.Fd()), part, home)
		if e != nil {
			return false, e
		}
		dir.Close()
		dir = next
	}
	obj := map[string]any{}
	mode := os.FileMode(0o600)
	sfd, e := syscall.Openat(int(dir.Fd()), "argv.json", syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	switch {
	case errors.Is(e, syscall.ENOENT):
	case e != nil:
		return false, e
	default:
		f := os.NewFile(uintptr(sfd), "argv")
		info, e := f.Stat()
		if e != nil {
			f.Close()
			return false, e
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || !info.Mode().IsRegular() || st.Nlink != 1 || int(st.Uid) != home.UID || info.Mode().Perm()&0022 != 0 || info.Size() > settingsMaxBytes {
			f.Close()
			return false, ErrSettingsUnsafe
		}
		mode = info.Mode().Perm()
		raw, e := io.ReadAll(io.LimitReader(f, settingsMaxBytes+1))
		f.Close()
		if e != nil {
			return false, e
		}
		if json.Unmarshal(raw, &obj) != nil {
			return false, nil // comments or other content: not ours to rewrite
		}
		if cur, _ := obj["locale"].(string); cur == locale {
			return false, nil
		}
	}
	obj["locale"] = locale
	out, e := json.MarshalIndent(obj, "", "  ")
	if e != nil {
		return false, e
	}
	var nonce [8]byte
	if _, e = rand.Read(nonce[:]); e != nil {
		return false, e
	}
	temp := ".openwises-argv-" + hex.EncodeToString(nonce[:])
	if e = writeAt(dir, temp, append(out, '\n'), home, mode); e != nil {
		syscall.Unlinkat(int(dir.Fd()), temp)
		return false, e
	}
	if e = syscall.Renameat(int(dir.Fd()), temp, int(dir.Fd()), "argv.json"); e != nil {
		syscall.Unlinkat(int(dir.Fd()), temp)
		return false, e
	}
	_ = dir.Sync()
	return true, nil
}

// applyAccountLocale sets the locale from users.lang (best effort).
func applyAccountLocale(ctx context.Context, db *sql.DB, id int64, home ManagedHome) {
	var lang sql.NullString
	if db != nil {
		_ = db.QueryRowContext(ctx, "SELECT lang FROM main.users WHERE id=?", id).Scan(&lang)
	}
	_, _ = ApplyCodeServerLocale(home, codeServerLocale(lang.String))
}

// CodeServerLocale is codeServerLocale for callers outside the package.
func CodeServerLocale(lang string) string { return codeServerLocale(lang) }
