//go:build linux

package wshygiene

import (
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
)

// Holder is one process that keeps the workspace busy: an agent
// conversation (any agent, whatever its program) or a sync (sftp / rsync /
// scp over SSH). Processes are matched by owner and paths only, never by
// command line; nothing here reads a command line.
type Holder struct {
	PID   int    `json:"pid"`
	UID   uint32 `json:"-"`
	Start uint64 `json:"start"` // clock ticks since boot (/proc/<pid>/stat field 22): pid reuse guard
	Seat  string `json:"seat,omitempty"`
	Kind  string `json:"kind"` // "session" (working folder inside) or "file" (open file inside: sync/upload)
}

// ErrProc: /proc could not be read (callers refuse).
var ErrProc = errors.New("wshygiene: cannot read processes")

// Holders lists the processes owned by one of uids whose working directory
// or an open file is inside one of dirs. procRoot is normally "/proc".
func Holders(procRoot string, uids map[uint32]bool, dirs []string) ([]Holder, error) {
	ents, e := os.ReadDir(procRoot)
	if e != nil {
		return nil, ErrProc
	}
	inside := func(p string) bool {
		p = strings.TrimSuffix(p, " (deleted)")
		for _, d := range dirs {
			d = filepath.Clean(d)
			if p == d || strings.HasPrefix(p, d+"/") {
				return true
			}
		}
		return false
	}
	var out []Holder
	for _, ent := range ents {
		pid, e := strconv.Atoi(ent.Name())
		if e != nil || pid <= 0 {
			continue
		}
		pd := filepath.Join(procRoot, ent.Name())
		st, e := os.Lstat(pd)
		if e != nil {
			continue
		}
		s, ok := st.Sys().(*syscall.Stat_t)
		if !ok || !uids[s.Uid] {
			continue
		}
		h := Holder{PID: pid, UID: s.Uid, Start: procStart(pd)}
		if l, e := os.Readlink(filepath.Join(pd, "cwd")); e == nil && inside(l) {
			h.Kind = "session"
		} else {
			fds, _ := os.ReadDir(filepath.Join(pd, "fd"))
			for _, fd := range fds {
				if l, e := os.Readlink(filepath.Join(pd, "fd", fd.Name())); e == nil && inside(l) {
					h.Kind = "file"
					break
				}
			}
		}
		if h.Kind != "" {
			out = append(out, h)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].PID < out[j].PID })
	return out, nil
}

// procStart reads field 22 (starttime) of <pd>/stat; 0 when unreadable.
func procStart(pd string) uint64 {
	b, e := os.ReadFile(filepath.Join(pd, "stat"))
	if e != nil {
		return 0
	}
	s := string(b)
	i := strings.LastIndexByte(s, ')') // the name may hold spaces
	if i < 0 {
		return 0
	}
	f := strings.Fields(s[i+1:])
	if len(f) < 20 {
		return 0
	}
	n, _ := strconv.ParseUint(f[19], 10, 64)
	return n
}

// BusyIn reports whether any holder exists (an unreadable /proc counts as
// busy: never move files under a writer we cannot see).
func BusyIn(procRoot string, uids map[uint32]bool, dirs []string) bool {
	h, e := Holders(procRoot, uids, dirs)
	return e != nil || len(h) > 0
}

// EndHolders sends SIGTERM to the chosen pids, but only to processes that
// are still holders now (same pid AND same start time, owned by one of
// uids, still inside dirs): a reused pid or a process that left the folder
// is never signalled. It returns how many were signalled.
func EndHolders(procRoot string, uids map[uint32]bool, dirs []string, chosen []Holder, kill func(int) error) (int, error) {
	now, e := Holders(procRoot, uids, dirs)
	if e != nil {
		return 0, e
	}
	live := map[int]Holder{}
	for _, h := range now {
		live[h.PID] = h
	}
	n := 0
	for _, c := range chosen {
		h, ok := live[c.PID]
		if !ok || h.Start != c.Start || c.Start == 0 {
			continue
		}
		if kill(c.PID) == nil {
			n++
		}
	}
	return n, nil
}
