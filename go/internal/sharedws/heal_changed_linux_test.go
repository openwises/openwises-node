//go:build linux

package sharedws

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// HealChanged repairs only entries changed since the cut-off (the 30 s quick
// pass); Heal still repairs everything.
func TestHealChangedOnlyRecent(t *testing.T) {
	dir := t.TempDir()
	gid := os.Getgid()
	old := filepath.Join(dir, "old.txt")
	if e := os.WriteFile(old, []byte("o"), 0600); e != nil {
		t.Fatal(e)
	}
	time.Sleep(20 * time.Millisecond)
	cut := time.Now()
	time.Sleep(20 * time.Millisecond)
	sub := filepath.Join(dir, "sub")
	if e := os.Mkdir(sub, 0700); e != nil {
		t.Fatal(e)
	}
	recent := filepath.Join(sub, "new.txt")
	if e := os.WriteFile(recent, []byte("n"), 0600); e != nil {
		t.Fatal(e)
	}
	_ = os.Chmod(recent, 0600)
	f := &FS{}
	if e := f.HealChanged(dir, gid, cut); e != nil {
		t.Fatal(e)
	}
	mode := func(p string) os.FileMode { st, _ := os.Stat(p); return st.Mode().Perm() }
	if m := mode(recent); m != 0660 {
		t.Fatalf("recent file not healed: %o", m)
	}
	if m := mode(old); m != 0600 {
		t.Fatalf("old file changed by the quick pass: %o", m)
	}
	if e := f.Heal(dir, gid); e != nil {
		t.Fatal(e)
	}
	if m := mode(old); m != 0660 {
		t.Fatalf("full heal missed the old file: %o", m)
	}
}
