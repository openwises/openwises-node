//go:build linux

package wshygiene

import (
	"os"
	"path/filepath"
	"testing"
)

func fakeProc(t *testing.T) (string, func(pid, cwd, fd, start string)) {
	proc := t.TempDir()
	return proc, func(pid, cwd, fd, start string) {
		_ = os.MkdirAll(filepath.Join(proc, pid, "fd"), 0700)
		_ = os.Symlink(cwd, filepath.Join(proc, pid, "cwd"))
		if fd != "" {
			_ = os.Symlink(fd, filepath.Join(proc, pid, "fd", "3"))
		}
		stat := pid + " (a b) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 " + start + " 0 0"
		_ = os.WriteFile(filepath.Join(proc, pid, "stat"), []byte(stat), 0600)
	}
}

const testWS = "/var/lib/openwises/ws/abc"

func TestBusyInByCwdAndOpenFile(t *testing.T) {
	proc, mk := fakeProc(t)
	me := map[uint32]bool{uint32(os.Getuid()): true}
	mk("10", "/home/x", "/tmp/y", "5")
	mk("9", testWS+"def", testWS+"def/f", "5") // another account whose key starts the same
	if BusyIn(proc, me, []string{testWS}) {
		t.Fatal("idle seen as busy")
	}
	if BusyIn(proc, me, []string{"/home/x/workspace"}) {
		t.Fatal("prefix without slash matched")
	}
	mk("11", "/home/x", testWS+"/sub/upload.part", "6")
	if !BusyIn(proc, me, []string{testWS}) {
		t.Fatal("open file (sync) not seen")
	}
	if BusyIn(proc, map[uint32]bool{4242424: true}, []string{testWS}) {
		t.Fatal("other owner counted")
	}
	proc2, mk2 := fakeProc(t)
	mk2("12", testWS, "", "7")
	if !BusyIn(proc2, me, []string{testWS}) {
		t.Fatal("agent cwd not seen")
	}
	if !BusyIn(filepath.Join(proc2, "missing"), me, []string{testWS}) {
		t.Fatal("unreadable /proc must refuse")
	}
}

func TestHoldersKindsAndStart(t *testing.T) {
	proc, mk := fakeProc(t)
	me := map[uint32]bool{uint32(os.Getuid()): true}
	mk("20", testWS+"/proj", "", "111")
	mk("21", "/home/x", testWS+"/a.part", "222")
	hs, e := Holders(proc, me, []string{testWS})
	if e != nil || len(hs) != 2 || hs[0].Kind != "session" || hs[0].Start != 111 || hs[1].Kind != "file" || hs[1].Start != 222 {
		t.Fatalf("%+v %v", hs, e)
	}
}

func TestEndHoldersOnlyLiveSameStart(t *testing.T) {
	proc, mk := fakeProc(t)
	me := map[uint32]bool{uint32(os.Getuid()): true}
	mk("30", testWS, "", "100")
	mk("31", "/home/x", "", "100") // left the folder
	mk("32", testWS, "", "300")    // pid reused: start differs from the listed one
	mk("34", testWS, "", "0")
	_ = os.Remove(filepath.Join(proc, "34", "stat")) // start unknown: never signalled
	var killed []int
	n, e := EndHolders(proc, me, []string{testWS},
		[]Holder{{PID: 30, Start: 100}, {PID: 31, Start: 100}, {PID: 32, Start: 299}, {PID: 33, Start: 1}, {PID: 34, Start: 0}},
		func(p int) error { killed = append(killed, p); return nil })
	if e != nil || n != 1 || len(killed) != 1 || killed[0] != 30 {
		t.Fatalf("%d %v %v", n, killed, e)
	}
}
