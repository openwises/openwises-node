//go:build linux

// Package wshygiene keeps an account's shared workspace tidy (
// 2026-12-06, 「清理重复文件」): the node lists byte-identical files of ONE
// account workspace, the user keeps one copy per group, the others go to a
// 30-day trash with restore. Same name with different content is only
// listed, never removed automatically. Nothing is ever deduplicated across
// accounts, and nothing is ever deleted because of space.
//
// Logs from this package carry counts and extensions only, never names.
package wshygiene

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// TrashRetention is how long a cleaned file can be restored.
const TrashRetention = 30 * 24 * time.Hour

// Bulk limits: above either one the user sees the totals and must confirm.
const (
	BulkFiles = 100
	BulkBytes = int64(1) << 30
)

// WarnPercent is the quota warning level.
const WarnPercent = 80

var (
	// ErrBusy: a sync or an agent session is active in the workspace.
	ErrBusy = errors.New("wshygiene: workspace busy")
	// ErrNeedsConfirm: a bulk clean without the explicit confirm.
	ErrNeedsConfirm = errors.New("wshygiene: bulk clean needs confirm")
	// ErrChanged: the file is no longer the copy that was listed.
	ErrChanged = errors.New("wshygiene: file changed since the scan")
	// ErrPath: a path outside the workspace or not a regular file.
	ErrPath = errors.New("wshygiene: bad path")
	// ErrNotFound: no such trash entry.
	ErrNotFound = errors.New("wshygiene: no such trash entry")
)

// File is one regular file of the workspace (Rel is slash-separated).
type File struct {
	Rel   string `json:"path"`
	Size  int64  `json:"size"`
	MTime int64  `json:"mtime"`
	Hash  string `json:"-"`
}

// DupGroup is a set of byte-identical files.
type DupGroup struct {
	Hash  string `json:"id"`
	Size  int64  `json:"size"`
	Files []File `json:"files"` // oldest first
	Free  int64  `json:"free"`  // bytes freed when one copy is kept
}

// NameGroup is a set of files with the same name and different content.
type NameGroup struct {
	Name  string `json:"name"`
	Files []File `json:"files"`
}

// Report is the result of one scan.
type Report struct {
	Files     int         `json:"files"`
	Bytes     int64       `json:"bytes"`
	Dups      []DupGroup  `json:"dups"`
	SameName  []NameGroup `json:"same_name"`
	DupFiles  int         `json:"dup_files"`  // copies that would go to the trash
	FreeBytes int64       `json:"free_bytes"` // space they use
}

type cacheKey struct {
	Ino   uint64
	MTime int64
	Size  int64
}

// HashCache remembers sha256 sums by inode + mtime + size.
type HashCache struct {
	m    map[cacheKey]string
	seen map[cacheKey]bool
}

type cacheRow struct {
	I uint64 `json:"i"`
	M int64  `json:"m"`
	S int64  `json:"s"`
	H string `json:"h"`
}

// LoadCache reads a cache file (a missing or bad file is an empty cache).
func LoadCache(path string) *HashCache {
	c := &HashCache{m: map[cacheKey]string{}, seen: map[cacheKey]bool{}}
	b, e := os.ReadFile(path)
	if e != nil {
		return c
	}
	var rows []cacheRow
	if json.Unmarshal(b, &rows) != nil {
		return c
	}
	for _, r := range rows {
		c.m[cacheKey{r.I, r.M, r.S}] = r.H
	}
	return c
}

// Save writes only the entries used by the last scan (0600, atomic).
func (c *HashCache) Save(path string) error {
	rows := []cacheRow{}
	for k, h := range c.m {
		if c.seen[k] {
			rows = append(rows, cacheRow{k.Ino, k.MTime, k.Size, h})
		}
	}
	b, _ := json.Marshal(rows)
	tmp := path + ".tmp"
	if e := os.WriteFile(tmp, b, 0600); e != nil {
		return e
	}
	return os.Rename(tmp, path)
}

// Hashed counts hashes computed (not served from the cache) in this process.
var Hashed int

func hashFile(path string) (string, error) {
	fd, e := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if e != nil {
		return "", e
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	h := sha256.New()
	if _, e = io.Copy(h, f); e != nil {
		return "", e
	}
	Hashed++
	return hex.EncodeToString(h.Sum(nil)), nil
}

func (c *HashCache) sum(path string, st *syscall.Stat_t) (string, error) {
	k := cacheKey{st.Ino, st.Mtim.Nano(), st.Size}
	c.seen[k] = true
	if h, ok := c.m[k]; ok {
		return h, nil
	}
	h, e := hashFile(path)
	if e != nil {
		return "", e
	}
	c.m[k] = h
	return h, nil
}

var seatSuffix = regexp.MustCompile(`\.seat-[A-Za-z0-9]+(-[0-9]+)?$`)

// baseName folds the migration clash suffix (name.seat-<tag>[-n]) back
// into the name, so both copies of a merged clash show side by side.
func baseName(rel string) string {
	return seatSuffix.ReplaceAllString(filepath.Base(rel), "")
}

// Scan lists the workspace dir. Symlinks and special files are skipped;
// empty files are never "duplicates" (nothing to free).
// SkipDir: folders whose copies are on purpose and must never be offered or moved: hidden
// folders (.git, .claude agent worktrees, .codex, .ow-live node copies, .venv, caches, IDE folders) and
// tool output (node_modules, __pycache__, venv, target).
func SkipDir(name string) bool {
	if strings.HasPrefix(name, ".") {
		return true
	}
	switch name {
	case "node_modules", "__pycache__", "venv", "target", "bower_components":
		return true
	}
	return false
}

func Scan(dir string, cache *HashCache) (Report, error) {
	var r Report
	if cache == nil {
		cache = LoadCache("")
	}
	var all []File
	stats := map[string]*syscall.Stat_t{}
	e := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() && p != dir && SkipDir(d.Name()) {
			return fs.SkipDir
		}
		if !d.Type().IsRegular() {
			return nil
		}
		info, e := d.Info()
		if e != nil {
			return nil
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			return nil
		}
		rel, _ := filepath.Rel(dir, p)
		f := File{Rel: filepath.ToSlash(rel), Size: st.Size, MTime: st.Mtim.Nano()}
		all = append(all, f)
		stats[f.Rel] = st
		r.Files++
		r.Bytes += st.Size
		return nil
	})
	if e != nil {
		return r, e
	}
	bySize := map[int64]int{}
	byName := map[string]int{}
	for _, f := range all {
		bySize[f.Size]++
		byName[baseName(f.Rel)]++
	}
	for i := range all {
		f := &all[i]
		if (f.Size > 0 && bySize[f.Size] > 1) || byName[baseName(f.Rel)] > 1 {
			h, e := cache.sum(filepath.Join(dir, filepath.FromSlash(f.Rel)), stats[f.Rel])
			if e == nil {
				f.Hash = h
			}
		}
	}
	groups := map[string][]File{}
	names := map[string][]File{}
	for _, f := range all {
		if f.Hash == "" {
			continue
		}
		if f.Size > 0 {
			groups[f.Hash] = append(groups[f.Hash], f)
		}
		names[baseName(f.Rel)] = append(names[baseName(f.Rel)], f)
	}
	for h, fs := range groups {
		if len(fs) < 2 {
			continue
		}
		sortOldest(fs)
		g := DupGroup{Hash: h[:16], Size: fs[0].Size, Files: fs, Free: fs[0].Size * int64(len(fs)-1)}
		r.Dups = append(r.Dups, g)
		r.DupFiles += len(fs) - 1
		r.FreeBytes += g.Free
	}
	sort.Slice(r.Dups, func(i, j int) bool {
		if r.Dups[i].Free != r.Dups[j].Free {
			return r.Dups[i].Free > r.Dups[j].Free
		}
		return r.Dups[i].Hash < r.Dups[j].Hash
	})
	for n, fs := range names {
		distinct := map[string]bool{}
		for _, f := range fs {
			distinct[f.Hash] = true
		}
		if len(distinct) < 2 {
			continue
		}
		sortOldest(fs)
		r.SameName = append(r.SameName, NameGroup{Name: n, Files: fs})
	}
	sort.Slice(r.SameName, func(i, j int) bool { return r.SameName[i].Name < r.SameName[j].Name })
	return r, nil
}

func sortOldest(fs []File) {
	sort.Slice(fs, func(i, j int) bool {
		if fs[i].MTime != fs[j].MTime {
			return fs[i].MTime < fs[j].MTime
		}
		return fs[i].Rel < fs[j].Rel
	})
}

// Move is one copy to put in the trash.
type Move struct {
	Rel   string
	Hash  string // full sha256 the file must still have
	Size  int64
	Group string
}

// Totals of a plan.
type Totals struct {
	Files int   `json:"files"`
	Bytes int64 `json:"bytes"`
}

// NeedsConfirm is the bulk rule (>100 files or >1 GB).
func (t Totals) NeedsConfirm() bool { return t.Files > BulkFiles || t.Bytes > BulkBytes }

// Plan keeps one copy per group: keep[group id] if it names a member,
// else the oldest. Only the listed groups (all when groups is nil).
func Plan(r Report, groups []string, keep map[string]string) ([]Move, Totals) {
	want := map[string]bool{}
	for _, g := range groups {
		want[g] = true
	}
	var moves []Move
	var t Totals
	// Only the groups the user named: no "all groups" (an old client's 「每组只保留一份」 took
	// groups across project folders and agent worktrees).
	if len(groups) == 0 {
		return nil, t
	}
	for _, g := range r.Dups {
		if !want[g.Hash] {
			continue
		}
		k := g.Files[0].Rel
		for _, f := range g.Files {
			if f.Rel == keep[g.Hash] {
				k = f.Rel
			}
		}
		for _, f := range g.Files {
			if f.Rel == k {
				continue
			}
			moves = append(moves, Move{Rel: f.Rel, Hash: f.Hash, Size: f.Size, Group: g.Hash})
			t.Files++
			t.Bytes += f.Size
		}
	}
	return moves, t
}

// Trash is one account's trash: <Root>/<id>/{f,meta.json}. Root must be on
// the same file system as the workspace (renames only) and outside it.
type Trash struct {
	Root string
	Now  func() time.Time
}

// Entry is one trashed file.
type Entry struct {
	ID        string `json:"id"`
	Rel       string `json:"path"`
	Size      int64  `json:"size"`
	DeletedAt int64  `json:"deleted_at"`
	Expires   int64  `json:"expires_at"`
}

func (t *Trash) now() time.Time {
	if t.Now != nil {
		return t.Now()
	}
	return time.Now()
}

// cleanRel refuses absolute paths, "..", and empty names.
func cleanRel(rel string) (string, error) {
	if rel == "" || strings.HasPrefix(rel, "/") || strings.ContainsRune(rel, 0) {
		return "", ErrPath
	}
	c := filepath.Clean(filepath.FromSlash(rel))
	if c == "." || c == ".." || strings.HasPrefix(c, ".."+string(filepath.Separator)) {
		return "", ErrPath
	}
	return c, nil
}

// noLinkPath checks that no directory between dir and dir/rel is a symlink.
func noLinkPath(dir, rel string) error {
	p := dir
	parts := strings.Split(rel, string(filepath.Separator))
	for _, part := range parts[:len(parts)-1] {
		p = filepath.Join(p, part)
		st, e := os.Lstat(p)
		if e != nil {
			return e
		}
		if !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
			return ErrPath
		}
	}
	return nil
}

func newID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// Put moves dir/rel into the trash after checking it still has wantHash
// (empty: no check).
func (t *Trash) Put(dir, rel, wantHash string) (Entry, error) {
	c, e := cleanRel(rel)
	if e != nil {
		return Entry{}, e
	}
	if e = noLinkPath(dir, c); e != nil {
		return Entry{}, ErrPath
	}
	src := filepath.Join(dir, c)
	st, e := os.Lstat(src)
	if e != nil || !st.Mode().IsRegular() {
		return Entry{}, ErrPath
	}
	if wantHash != "" {
		h, e := hashFile(src)
		if e != nil || h != wantHash {
			return Entry{}, ErrChanged
		}
	}
	if e = os.MkdirAll(t.Root, 0700); e != nil {
		return Entry{}, e
	}
	now := t.now()
	ent := Entry{ID: newID(), Rel: filepath.ToSlash(c), Size: st.Size(), DeletedAt: now.Unix(), Expires: now.Add(TrashRetention).Unix()}
	box := filepath.Join(t.Root, ent.ID)
	if e = os.Mkdir(box, 0700); e != nil {
		return Entry{}, e
	}
	meta, _ := json.Marshal(ent)
	if e = os.WriteFile(filepath.Join(box, "meta.json"), meta, 0600); e != nil {
		_ = os.RemoveAll(box)
		return Entry{}, e
	}
	if e = os.Rename(src, filepath.Join(box, "f")); e != nil {
		_ = os.RemoveAll(box)
		return Entry{}, e
	}
	return ent, nil
}

var idRe = regexp.MustCompile(`^[0-9a-f]{16}$`)

func (t *Trash) read(id string) (Entry, error) {
	if !idRe.MatchString(id) {
		return Entry{}, ErrNotFound
	}
	b, e := os.ReadFile(filepath.Join(t.Root, id, "meta.json"))
	if e != nil {
		return Entry{}, ErrNotFound
	}
	var ent Entry
	if json.Unmarshal(b, &ent) != nil || ent.ID != id {
		return Entry{}, ErrNotFound
	}
	return ent, nil
}

// List returns the entries, newest first.
func (t *Trash) List() ([]Entry, error) {
	ds, e := os.ReadDir(t.Root)
	if errors.Is(e, os.ErrNotExist) {
		return nil, nil
	}
	if e != nil {
		return nil, e
	}
	var out []Entry
	for _, d := range ds {
		if ent, e := t.read(d.Name()); e == nil {
			out = append(out, ent)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].DeletedAt > out[j].DeletedAt })
	return out, nil
}

// Restore moves an entry back to its path (a name now taken gets
// ".restored", "-2" ...). It returns the path used.
func (t *Trash) Restore(dir, id string, mkdir func(string) error) (string, error) {
	ent, e := t.read(id)
	if e != nil {
		return "", e
	}
	c, e := cleanRel(ent.Rel)
	if e != nil {
		return "", e
	}
	parent := filepath.Dir(filepath.Join(dir, c))
	if e = os.MkdirAll(parent, 0770); e != nil {
		return "", e
	}
	if mkdir != nil {
		if e = mkdir(parent); e != nil {
			return "", e
		}
	}
	if e = noLinkPath(dir, c); e != nil {
		return "", ErrPath
	}
	dst := filepath.Join(dir, c)
	for i := 1; ; i++ {
		if _, e := os.Lstat(dst); errors.Is(e, os.ErrNotExist) {
			break
		}
		dst = filepath.Join(dir, c) + ".restored"
		if i > 1 {
			dst += "-" + itoa(i)
		}
	}
	if e = os.Rename(filepath.Join(t.Root, id, "f"), dst); e != nil {
		return "", e
	}
	_ = os.RemoveAll(filepath.Join(t.Root, id))
	r, _ := filepath.Rel(dir, dst)
	return filepath.ToSlash(r), nil
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b [20]byte
	n := len(b)
	for i > 0 {
		n--
		b[n] = byte('0' + i%10)
		i /= 10
	}
	return string(b[n:])
}

// Purge removes entries past TrashRetention; it returns the count.
func (t *Trash) Purge() (int, error) {
	ents, e := t.List()
	if e != nil {
		return 0, e
	}
	n := 0
	now := t.now().Unix()
	for _, ent := range ents {
		if ent.Expires <= now {
			if os.RemoveAll(filepath.Join(t.Root, ent.ID)) == nil {
				n++
			}
		}
	}
	return n, nil
}

// Bytes is the space the trash uses.
func (t *Trash) Bytes() int64 {
	ents, _ := t.List()
	var n int64
	for _, e := range ents {
		n += e.Size
	}
	return n
}

// CleanRequest is one user-initiated clean.
type CleanRequest struct {
	Groups  []string          // group ids to clean (none: nothing is cleaned)
	Keep    map[string]string // group id -> path to keep
	Confirm bool              // the user confirmed the bulk totals
}

// CleanResult says what moved.
type CleanResult struct {
	Totals
	Skipped int     `json:"skipped"` // changed since the scan: left in place
	Entries []Entry `json:"-"`
}

// Clean re-scans, plans and moves the other copies to the trash. busy is
// asked first (a sync or an agent session in the folder refuses).
func Clean(dir string, cache *HashCache, trash *Trash, req CleanRequest, busy func() bool) (CleanResult, error) {
	var res CleanResult
	if busy != nil && busy() {
		return res, ErrBusy
	}
	r, e := Scan(dir, cache)
	if e != nil {
		return res, e
	}
	moves, t := Plan(r, req.Groups, req.Keep)
	if t.NeedsConfirm() && !req.Confirm {
		res.Totals = t
		return res, ErrNeedsConfirm
	}
	for _, m := range moves {
		ent, e := trash.Put(dir, m.Rel, m.Hash)
		if e != nil {
			res.Skipped++
			continue
		}
		res.Entries = append(res.Entries, ent)
		res.Files++
		res.Bytes += m.Size
	}
	return res, nil
}

// Delete moves chosen paths (a same-name pick) to the trash.
func Delete(dir string, trash *Trash, paths []string, confirm bool, busy func() bool) (CleanResult, error) {
	var res CleanResult
	if busy != nil && busy() {
		return res, ErrBusy
	}
	var t Totals
	for _, p := range paths {
		c, e := cleanRel(p)
		if e != nil {
			return res, e
		}
		st, e := os.Lstat(filepath.Join(dir, c))
		if e != nil || !st.Mode().IsRegular() {
			return res, ErrPath
		}
		t.Files++
		t.Bytes += st.Size()
	}
	if t.NeedsConfirm() && !confirm {
		res.Totals = t
		return res, ErrNeedsConfirm
	}
	for _, p := range paths {
		ent, e := trash.Put(dir, p, "")
		if e != nil {
			res.Skipped++
			continue
		}
		res.Entries = append(res.Entries, ent)
		res.Files++
		res.Bytes += ent.Size
	}
	return res, nil
}

// Usage is the bytes of regular files under dir (by allocated blocks
// would hide sparse tricks; apparent size is what the user understands).
func Usage(dir string) int64 {
	var n int64
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return nil
		}
		if info, e := d.Info(); e == nil {
			n += info.Size()
		}
		return nil
	})
	return n
}

// QuotaLevel is "ok", "warn" (>= 80 %) or "over"; quota <= 0 means none.
func QuotaLevel(used, quota int64) string {
	switch {
	case quota <= 0:
		return "ok"
	case used >= quota:
		return "over"
	case used*100 >= quota*WarnPercent:
		return "warn"
	}
	return "ok"
}

// Disk is the node disk state of the workspace file system.
type Disk struct {
	Total int64 `json:"total"`
	Free  int64 `json:"free"`
	Full  bool  `json:"nearly_full"`
}

// DiskNearlyFull: less than 5 % or less than 2 GiB free.
func DiskNearlyFull(total, free int64) bool {
	return free < 2<<30 || free*100 < total*5
}

// DiskOf reads the file system of path.
func DiskOf(path string) (Disk, error) {
	var s unix.Statfs_t
	if e := unix.Statfs(path, &s); e != nil {
		return Disk{}, e
	}
	d := Disk{Total: int64(s.Blocks) * s.Bsize, Free: int64(s.Bavail) * s.Bsize}
	d.Full = DiskNearlyFull(d.Total, d.Free)
	return d, nil
}

// ExtCounts summarises paths for logs: extension -> count, no names.
func ExtCounts(paths []string) map[string]int {
	out := map[string]int{}
	for _, p := range paths {
		x := strings.ToLower(filepath.Ext(p))
		if x == "" || len(x) > 10 {
			x = "(none)"
		}
		out[x]++
	}
	return out
}

// MkdirPrivate makes parent and dir root-only (0700) if missing and refuses
// a symlink or a non-directory on either.
func MkdirPrivate(parent, dir string) error {
	for _, p := range []string{parent, dir} {
		if e := os.Mkdir(p, 0700); e != nil && !os.IsExist(e) {
			return e
		}
		st, e := os.Lstat(p)
		if e != nil {
			return e
		}
		if !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
			return ErrPath
		}
		if st.Mode().Perm() != 0700 {
			if e = os.Chmod(p, 0700); e != nil {
				return e
			}
		}
	}
	return nil
}
