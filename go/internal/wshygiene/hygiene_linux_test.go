//go:build linux

package wshygiene

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func put(t *testing.T, dir, rel, body string, age time.Duration) {
	t.Helper()
	p := filepath.Join(dir, rel)
	if e := os.MkdirAll(filepath.Dir(p), 0770); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(p, []byte(body), 0660); e != nil {
		t.Fatal(e)
	}
	when := time.Now().Add(-age)
	_ = os.Chtimes(p, when, when)
}

func ws(t *testing.T) (string, *Trash) {
	root := t.TempDir()
	dir := filepath.Join(root, "ws")
	_ = os.Mkdir(dir, 0770)
	return dir, &Trash{Root: filepath.Join(root, "trash")}
}

func TestScanListsOnlyIdenticalGroups(t *testing.T) {
	dir, _ := ws(t)
	put(t, dir, "a/report.pdf", "same-bytes", 3*time.Hour)
	put(t, dir, "b/report copy.pdf", "same-bytes", 2*time.Hour)
	put(t, dir, "c/x.pdf", "same-bytes", time.Hour)
	put(t, dir, "d/other.pdf", "diff-bytes", time.Hour) // same size, other content
	put(t, dir, "e/empty1", "", time.Hour)
	put(t, dir, "e/empty2", "", time.Hour)
	_ = os.Symlink("a/report.pdf", filepath.Join(dir, "link.pdf"))
	r, e := Scan(dir, nil)
	if e != nil {
		t.Fatal(e)
	}
	if len(r.Dups) != 1 || len(r.Dups[0].Files) != 3 {
		t.Fatalf("groups %+v", r.Dups)
	}
	if r.Dups[0].Files[0].Rel != "a/report.pdf" {
		t.Fatalf("oldest first: %+v", r.Dups[0].Files)
	}
	if r.DupFiles != 2 || r.FreeBytes != 20 {
		t.Fatalf("totals %d %d", r.DupFiles, r.FreeBytes)
	}
}

func TestSameNameDifferentContentListedNotPlanned(t *testing.T) {
	dir, tr := ws(t)
	put(t, dir, "notes.md", "v1", 2*time.Hour)
	put(t, dir, "notes.md.seat-abc123", "version two", time.Hour)
	put(t, dir, "sub/notes.md", "v3!", time.Hour)
	put(t, dir, "a/same.txt", "identical", time.Hour) // same name, same bytes: a dup, not a choice
	put(t, dir, "b/same.txt", "identical", time.Hour)
	r, _ := Scan(dir, nil)
	if len(r.SameName) != 1 || r.SameName[0].Name != "notes.md" || len(r.SameName[0].Files) != 3 {
		t.Fatalf("same name %+v", r.SameName)
	}
	res, e := Clean(dir, nil, tr, CleanRequest{Groups: allGroups(dir)}, nil)
	if e != nil || res.Files != 1 {
		t.Fatalf("auto clean touched same-name files: %+v %v", res, e)
	}
	for _, p := range []string{"notes.md", "notes.md.seat-abc123", "sub/notes.md"} {
		if _, e := os.Stat(filepath.Join(dir, p)); e != nil {
			t.Fatal(p, e)
		}
	}
}

func TestCacheByInodeMtimeSize(t *testing.T) {
	dir, _ := ws(t)
	put(t, dir, "a", "xx", time.Hour)
	put(t, dir, "b", "xx", time.Hour)
	cp := filepath.Join(t.TempDir(), "cache.json")
	c := LoadCache(cp)
	Hashed = 0
	_, _ = Scan(dir, c)
	if Hashed != 2 {
		t.Fatalf("first scan hashed %d", Hashed)
	}
	_ = c.Save(cp)
	Hashed = 0
	_, _ = Scan(dir, LoadCache(cp))
	if Hashed != 0 {
		t.Fatalf("cached scan hashed %d", Hashed)
	}
	put(t, dir, "b", "yy", 0) // new mtime
	Hashed = 0
	_, _ = Scan(dir, LoadCache(cp))
	if Hashed != 1 {
		t.Fatalf("changed file not re-hashed: %d", Hashed)
	}
}

func TestCleanKeepsOldestOrPickAndRestores(t *testing.T) {
	dir, tr := ws(t)
	put(t, dir, "old", "dup", 3*time.Hour)
	put(t, dir, "mid", "dup", 2*time.Hour)
	put(t, dir, "new", "dup", time.Hour)
	r, _ := Scan(dir, nil)
	g := r.Dups[0].Hash
	res, e := Clean(dir, nil, tr, CleanRequest{Groups: allGroups(dir), Keep: map[string]string{g: "mid"}}, nil)
	if e != nil || res.Files != 2 {
		t.Fatalf("%+v %v", res, e)
	}
	if _, e := os.Stat(filepath.Join(dir, "mid")); e != nil {
		t.Fatal("picked copy gone")
	}
	for _, p := range []string{"old", "new"} {
		if _, e := os.Stat(filepath.Join(dir, p)); !os.IsNotExist(e) {
			t.Fatal(p, "still there")
		}
	}
	ents, _ := tr.List()
	if len(ents) != 2 {
		t.Fatalf("trash %d", len(ents))
	}
	for _, ent := range ents {
		if ent.Expires-ent.DeletedAt != int64(TrashRetention/time.Second) {
			t.Fatal("not 30 days")
		}
		if _, e := tr.Restore(dir, ent.ID, nil); e != nil {
			t.Fatal(e)
		}
	}
	for _, p := range []string{"old", "mid", "new"} {
		if b, e := os.ReadFile(filepath.Join(dir, p)); e != nil || string(b) != "dup" {
			t.Fatal(p, e)
		}
	}
	// default keeps the oldest
	dir2, tr2 := ws(t)
	put(t, dir2, "o", "z", 2*time.Hour)
	put(t, dir2, "n", "z", time.Hour)
	_, _ = Clean(dir2, nil, tr2, CleanRequest{Groups: allGroups(dir2)}, nil)
	if _, e := os.Stat(filepath.Join(dir2, "o")); e != nil {
		t.Fatal("oldest not kept")
	}
}

func TestRestoreNameTaken(t *testing.T) {
	dir, tr := ws(t)
	put(t, dir, "f.txt", "one", time.Hour)
	ent, e := tr.Put(dir, "f.txt", "")
	if e != nil {
		t.Fatal(e)
	}
	put(t, dir, "f.txt", "new", 0)
	got, e := tr.Restore(dir, ent.ID, nil)
	if e != nil || got != "f.txt.restored" {
		t.Fatalf("%q %v", got, e)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "f.txt")); string(b) != "new" {
		t.Fatal("overwrote the newer file")
	}
}

func TestBulkNeedsConfirm(t *testing.T) {
	dir, tr := ws(t)
	for i := 0; i < BulkFiles+2; i++ {
		put(t, dir, filepath.Join("d", itoa(i)), "same", time.Duration(i)*time.Minute)
	}
	res, e := Clean(dir, nil, tr, CleanRequest{Groups: allGroups(dir)}, nil)
	if !errors.Is(e, ErrNeedsConfirm) || res.Files != BulkFiles+1 {
		t.Fatalf("%+v %v", res, e)
	}
	if ents, _ := tr.List(); len(ents) != 0 {
		t.Fatal("moved without confirm")
	}
	res, e = Clean(dir, nil, tr, CleanRequest{Groups: allGroups(dir), Confirm: true}, nil)
	if e != nil || res.Files != BulkFiles+1 {
		t.Fatalf("%+v %v", res, e)
	}
	if !(Totals{Files: 1, Bytes: BulkBytes + 1}).NeedsConfirm() {
		t.Fatal("bytes rule")
	}
}

func TestBusyRefuses(t *testing.T) {
	dir, tr := ws(t)
	put(t, dir, "a", "q", time.Hour)
	put(t, dir, "b", "q", 0)
	if _, e := Clean(dir, nil, tr, CleanRequest{}, func() bool { return true }); !errors.Is(e, ErrBusy) {
		t.Fatal(e)
	}
	if _, e := Delete(dir, tr, []string{"a"}, false, func() bool { return true }); !errors.Is(e, ErrBusy) {
		t.Fatal(e)
	}
	if _, e := os.Stat(filepath.Join(dir, "b")); e != nil {
		t.Fatal("touched while busy")
	}
}

func TestChangedSinceScanSkipped(t *testing.T) {
	dir, tr := ws(t)
	put(t, dir, "a", "q", time.Hour)
	put(t, dir, "b", "q", 0)
	r, _ := Scan(dir, nil)
	moves, _ := Plan(r, groupIDs(r), nil)
	put(t, dir, moves[0].Rel, "w", 0)
	if _, e := tr.Put(dir, moves[0].Rel, moves[0].Hash); !errors.Is(e, ErrChanged) {
		t.Fatal(e)
	}
}

func TestPathsStayInside(t *testing.T) {
	dir, tr := ws(t)
	outside := filepath.Join(filepath.Dir(dir), "outside")
	_ = os.WriteFile(outside, []byte("x"), 0600)
	_ = os.Symlink(filepath.Dir(dir), filepath.Join(dir, "up"))
	for _, p := range []string{"../outside", "/etc/passwd", "up/outside", "", "."} {
		if _, e := tr.Put(dir, p, ""); e == nil {
			t.Fatalf("%q accepted", p)
		}
	}
	if _, e := os.Stat(outside); e != nil {
		t.Fatal("outside file moved")
	}
	if _, e := tr.Restore(dir, "../../x", nil); !errors.Is(e, ErrNotFound) {
		t.Fatal(e)
	}
}

func TestPurgeAfter30Days(t *testing.T) {
	dir, tr := ws(t)
	now := time.Now()
	tr.Now = func() time.Time { return now }
	put(t, dir, "a", "1", 0)
	put(t, dir, "b", "2", 0)
	_, _ = tr.Put(dir, "a", "")
	tr.Now = func() time.Time { return now.Add(10 * 24 * time.Hour) }
	_, _ = tr.Put(dir, "b", "")
	tr.Now = func() time.Time { return now.Add(TrashRetention + time.Hour) }
	n, _ := tr.Purge()
	ents, _ := tr.List()
	if n != 1 || len(ents) != 1 || ents[0].Rel != "b" {
		t.Fatalf("%d %+v", n, ents)
	}
}

func TestQuotaAndDisk(t *testing.T) {
	cases := []struct {
		u, q int64
		want string
	}{{79, 100, "ok"}, {80, 100, "warn"}, {100, 100, "over"}, {5, 0, "ok"}}
	for _, c := range cases {
		if g := QuotaLevel(c.u, c.q); g != c.want {
			t.Fatalf("%d/%d %s", c.u, c.q, g)
		}
	}
	if !DiskNearlyFull(10<<30, 1<<30) || !DiskNearlyFull(100<<30, 1<<30) || !DiskNearlyFull(1000<<30, 40<<30) || DiskNearlyFull(100<<30, 20<<30) {
		t.Fatal("disk rule")
	}
}

func TestExtCountsNoNames(t *testing.T) {
	m := ExtCounts([]string{"secret/plan.PDF", "x.pdf", "README"})
	if m[".pdf"] != 2 || m["(none)"] != 1 {
		t.Fatal(m)
	}
	for k := range m {
		if strings.Contains(k, "plan") || strings.Contains(k, "secret") {
			t.Fatal("name leaked")
		}
	}
}

func groupIDs(r Report) []string {
	var ids []string
	for _, g := range r.Dups {
		ids = append(ids, g.Hash)
	}
	return ids
}

func allGroups(dir string) []string {
	r, _ := Scan(dir, nil)
	return groupIDs(r)
}

// agent worktrees, .git, node_modules and other tool or hidden folders are never offered, and a
// request without named groups cleans nothing.
func TestToolAndHiddenFoldersAreNeverOffered(t *testing.T) {
	dir, tr := ws(t)
	for _, p := range []string{".claude/worktrees/agent-a/deploy/x.py", "deploy/x.py", ".git/objects/ab/cd", "node_modules/m/i.js", "a/node_modules/m/i.js", ".ow-live/id/site/x.py", "web/.cache/c"} {
		put(t, dir, p, "same", 0)
	}
	put(t, dir, "design/y.py", "other", 0)
	put(t, dir, "deploy/y.py", "other", 0)
	r, e := Scan(dir, nil)
	if e != nil {
		t.Fatal(e)
	}
	for _, g := range r.Dups {
		for _, f := range g.Files {
			if strings.Contains(f.Rel, ".claude/") || strings.Contains(f.Rel, ".git/") || strings.Contains(f.Rel, "node_modules/") || strings.Contains(f.Rel, ".ow-live/") || strings.Contains(f.Rel, ".cache/") {
				t.Fatalf("offered %s", f.Rel)
			}
		}
	}
	if len(r.Dups) != 1 || len(r.Dups[0].Files) != 2 {
		t.Fatalf("want only design/y.py + deploy/y.py, got %+v", r.Dups)
	}
	if moves, _ := Plan(r, nil, nil); len(moves) != 0 {
		t.Fatal("no named groups must clean nothing")
	}
	res, e := Clean(dir, nil, tr, CleanRequest{}, nil)
	if e != nil || res.Files != 0 {
		t.Fatalf("clean without groups moved %d (%v)", res.Files, e)
	}
	for _, d := range []string{".git", ".claude", ".codex", ".ow-live", "node_modules", "__pycache__", "target"} {
		if !SkipDir(d) {
			t.Fatal(d)
		}
	}
	if SkipDir("deploy") || SkipDir("src") {
		t.Fatal("ordinary folders are scanned")
	}
}
