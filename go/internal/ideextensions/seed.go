package ideextensions

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	_ "modernc.org/sqlite"
)

// ErrSeed is the source's user-facing IdeError for any seed failure.
var ErrSeed = errors.New("无法初始化 IDE 默认扩展状态，请管理员检查权限。")

var (
	errUnsafePath    = errors.New("Unsafe IDE storage path")
	errUnsafeFile    = errors.New("Unsafe IDE storage file")
	errInvalidLayout = errors.New("Invalid IDE activity layout")
)

const (
	keyDisabled = "extensionsIdentifiers/disabled"
	keyViews    = "workbench.activity.pinnedViewlets2"
	claudeID    = "Anthropic.claude-code"
	testingView = "workbench.view.testing"
)

// StoredValue is one ItemTable value as sqlite3 would return it: Present=false
// for a missing row; otherwise exactly one of Text, Bytes, Number or Null.
type StoredValue struct {
	Present bool
	Text    *string
	Bytes   []byte
	Number  bool // INTEGER/REAL: json.loads(int|float) raises TypeError
	Null    bool
}

func loadStored(v StoredValue) (*pyValue, error) {
	switch {
	case v.Text != nil:
		return pyLoadsText(*v.Text)
	case v.Bytes != nil:
		return pyLoadsBytes(v.Bytes)
	default:
		return nil, errJSON
	}
}

func defaultViews() *pyValue {
	list := &pyValue{kind: pyList}
	for order, name := range []string{"workbench.view.explorer", "workbench.view.search", "workbench.view.scm", "workbench.view.debug", "workbench.view.extensions"} {
		item := &pyValue{kind: pyDict}
		item.set("id", pyString(name))
		item.set("pinned", &pyValue{kind: pyBool, b: true})
		item.set("visible", &pyValue{kind: pyBool, b: true})
		item.set("order", &pyValue{kind: pyInt, i: bigInt(int64(order))})
		list.list = append(list.list, item)
	}
	return list
}

// SeedDisabledValue computes the new extensionsIdentifiers/disabled value:
// Anthropic.claude-code is appended unless an item's id already matches it
// case-insensitively; every other user choice is preserved. Errors mirror the
// Python evaluation order (items are inspected only until the first match).
func SeedDisabledValue(stored StoredValue) (string, error) {
	disabled := &pyValue{kind: pyList}
	if stored.Present {
		v, err := loadStored(stored)
		if err != nil {
			return "", err
		}
		disabled = v
	}
	if disabled.kind != pyList {
		return "", errJSON // iteration/.get/.append would raise
	}
	found := false
	for _, item := range disabled.list {
		if item.kind != pyDict {
			return "", errJSON // AttributeError: .get on a non-dict
		}
		id, ok := item.get("id")
		if !ok {
			id = pyString("")
		}
		if id.kind != pyStr {
			return "", errJSON // AttributeError: .lower on a non-str
		}
		if runesEqual(pyLower(id.s), "anthropic.claude-code") {
			found = true
			break
		}
	}
	if !found {
		entry := &pyValue{kind: pyDict}
		entry.set("id", pyString(claudeID))
		disabled.list = append(disabled.list, entry)
	}
	return pyDumps(disabled), nil
}

// SeedViewsValue computes the new workbench.activity.pinnedViewlets2 value:
// the built-in Testing view is unpinned and hidden (added if absent); every
// other view and field keeps its position and value.
func SeedViewsValue(stored StoredValue) (string, error) {
	views := defaultViews()
	if stored.Present {
		v, err := loadStored(stored)
		if err != nil {
			return "", err
		}
		views = v
	}
	if views.kind != pyList {
		return "", errInvalidLayout
	}
	var testing *pyValue
	for _, item := range views.list {
		if item.kind != pyDict {
			return "", errJSON // AttributeError: .get on a non-dict
		}
		if id, ok := item.get("id"); ok && id.kind == pyStr && runesEqual(id.s, testingView) {
			testing = item
			break
		}
	}
	if testing == nil {
		entry := &pyValue{kind: pyDict}
		entry.set("id", pyString(testingView))
		entry.set("pinned", &pyValue{kind: pyBool})
		entry.set("visible", &pyValue{kind: pyBool})
		views.list = append(views.list, entry)
	} else {
		testing.set("pinned", &pyValue{kind: pyBool})
		testing.set("visible", &pyValue{kind: pyBool})
	}
	return pyDumps(views), nil
}

// realpathNonStrict mirrors os.path.realpath(strict=False) for an absolute path.
func realpathNonStrict(path string, depth int) string {
	if depth > 40 {
		return path
	}
	parts := strings.Split(path, "/")
	cur := "/"
	for i, comp := range parts {
		switch comp {
		case "", ".":
			continue
		case "..":
			cur = filepath.Dir(cur)
			continue
		}
		next := filepath.Join(cur, comp)
		fi, err := os.Lstat(next)
		if err != nil || fi.Mode()&os.ModeSymlink == 0 {
			cur = next
			continue
		}
		target, err := os.Readlink(next)
		if err != nil {
			cur = next
			continue
		}
		if !filepath.IsAbs(target) {
			target = cur + "/" + target
		}
		rest := strings.Join(parts[i+1:], "/")
		return realpathNonStrict(realpathNonStrict(target, depth+1)+"/"+rest, depth+1)
	}
	return cur
}

// pathlibNormalize mirrors pathlib.Path(str): drop empty and "." components,
// keep "..".
func pathlibNormalize(p string) string {
	out := []string{}
	for _, c := range strings.Split(p, "/") {
		if c != "" && c != "." {
			out = append(out, c)
		}
	}
	return "/" + strings.Join(out, "/")
}

// SeedDisabledAt applies the seed to <home>/.local/share/code-server/User/
// globalStorage/state.vscdb exactly as the source helper does when it runs as
// the target OS user: refuse an unresolved (symlinked) storage path or a
// symlinked state file, create only the last directory (0700), create a new
// state file 0600, keep table creation in autocommit, write both values in one
// transaction (any error rolls back both) and chmod 0600 only on success. The
// caller must already be that user; switching users is Q41.b.
func SeedDisabledAt(ctx context.Context, home string) error {
	if !filepath.IsAbs(home) {
		return fmt.Errorf("%w: home must be absolute", ErrSeed)
	}
	directory := pathlibNormalize(home + "/.local/share/code-server/User/globalStorage")
	if realpathNonStrict(directory, 0) != directory {
		return fmt.Errorf("%w: %v", ErrSeed, errUnsafePath)
	}
	if err := os.Mkdir(directory, 0o700); err != nil {
		if !errors.Is(err, os.ErrExist) {
			return fmt.Errorf("%w: %v", ErrSeed, err)
		}
		if fi, err := os.Stat(directory); err != nil || !fi.IsDir() {
			return fmt.Errorf("%w: storage path is not a directory", ErrSeed)
		}
	}
	path := directory + "/state.vscdb"
	fi, err := os.Lstat(path)
	switch {
	case err == nil && fi.Mode()&os.ModeSymlink != 0:
		return fmt.Errorf("%w: %v", ErrSeed, errUnsafeFile)
	case errors.Is(err, os.ErrNotExist):
		f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrSeed, err)
		}
		if err := f.Close(); err != nil {
			return fmt.Errorf("%w: %v", ErrSeed, err)
		}
	case err != nil:
		return fmt.Errorf("%w: %v", ErrSeed, err)
	}
	if err := seedDatabase(ctx, path); err != nil {
		return fmt.Errorf("%w: %v", ErrSeed, err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		return fmt.Errorf("%w: %v", ErrSeed, err)
	}
	return nil
}

func readStored(ctx context.Context, q interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, key string) (StoredValue, error) {
	var v any
	err := q.QueryRowContext(ctx, "SELECT value FROM ItemTable WHERE key=?", key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return StoredValue{}, nil
	}
	if err != nil {
		return StoredValue{}, err
	}
	switch x := v.(type) {
	case nil:
		return StoredValue{Present: true, Null: true}, nil
	case string:
		return StoredValue{Present: true, Text: &x}, nil
	case []byte:
		return StoredValue{Present: true, Bytes: append([]byte{}, x...)}, nil
	default:
		return StoredValue{Present: true, Number: true}, nil
	}
}

func seedDatabase(ctx context.Context, path string) (err error) {
	// Q41.a.R1: a legal filename may contain URI punctuation ("?", "#", "%");
	// encode the path and keep the options in a separate query so the path can
	// never be truncated into another database or read as connection options.
	u := url.URL{Scheme: "file", Path: path, RawQuery: "_pragma=busy_timeout(5000)"}
	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, db.Close()) }()
	conn, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, conn.Close()) }()
	if _, err = conn.ExecContext(ctx, "CREATE TABLE IF NOT EXISTS ItemTable (key TEXT UNIQUE ON CONFLICT REPLACE, value BLOB)"); err != nil {
		return err
	}
	stored, err := readStored(ctx, conn, keyDisabled)
	if err != nil {
		return err
	}
	disabled, err := SeedDisabledValue(stored)
	if err != nil {
		return err
	}
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			err = errors.Join(err, tx.Rollback())
		}
	}()
	if _, err = tx.ExecContext(ctx, "INSERT OR REPLACE INTO ItemTable(key,value) VALUES(?,?)", keyDisabled, disabled); err != nil {
		return err
	}
	storedViews, err := readStored(ctx, tx, keyViews)
	if err != nil {
		return err
	}
	views, err := SeedViewsValue(storedViews)
	if err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, "INSERT OR REPLACE INTO ItemTable(key,value) VALUES(?,?)", keyViews, views); err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	committed = true
	return nil
}
