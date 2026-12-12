//go:build linux

package ops

// wshygiene_linux.go — 「清理重复文件」 for one buyer account's shared
// workspace. The root worker resolves the account from the
// seat user itself (market_seats.buyer_ref), so a seat can only ever see and
// clean its own account's files: nothing crosses accounts.

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"syscall"

	"openwises/platform/internal/ide"
	"openwises/platform/internal/sharedws"
	"openwises/platform/internal/wshygiene"
)

// HygieneTrashRoot holds one 0700 root-only trash per account, on the same
// file system as sharedws.DefaultRoot (moves are renames).
const HygieneTrashRoot = "/var/lib/openwises/ws-trash"

// HygieneArgs are the user's choices (Desktop -> web -> worker).
type HygieneArgs struct {
	Groups  []string          `json:"groups,omitempty"`
	Keep    map[string]string `json:"keep,omitempty"`
	Paths   []string          `json:"paths,omitempty"`
	TrashID string            `json:"trash_id,omitempty"`
	// End: the holders the user chose to end (ws-end), as ws-clean listed them.
	End     []wshygiene.Holder `json:"end,omitempty"`
	Confirm bool               `json:"confirm,omitempty"`
}

// HygieneResult is what the worker answers; State is "ok", "busy",
// "needs_confirm" or "private" (a node-local user without a shared space).
type HygieneResult struct {
	State    string             `json:"state"`
	Report   *wshygiene.Report  `json:"report,omitempty"`
	Totals   *wshygiene.Totals  `json:"totals,omitempty"`
	Skipped  int                `json:"skipped,omitempty"`
	Trash    []wshygiene.Entry  `json:"trash,omitempty"`
	Restored string             `json:"restored,omitempty"`
	Used     int64              `json:"used"`
	TrashUse int64              `json:"trash_bytes"`
	HomeUse  int64              `json:"home_bytes"` // part of Used: the account home
	Disk     *wshygiene.Disk    `json:"disk,omitempty"`
	Holders  []wshygiene.Holder `json:"holders,omitempty"` // state busy: who holds the folder
	Ended    int                `json:"ended,omitempty"`
	Exts     map[string]int     `json:"-"`
}

// ErrHygieneAction: unknown action.
var ErrHygieneAction = errors.New("wshygiene: unknown action")

// hygieneProcRoot is /proc (tests swap it).
var hygieneProcRoot = "/proc"

// seatsOf lists the OS accounts of every seat of the same buyer account.
func (a *AccountLocker) seatsOf(ctx context.Context, id int64) ([]lockAccount, error) {
	rows, e := a.db.QueryContext(ctx, `SELECT DISTINCT u.username FROM main.market_seats m JOIN main.users u ON u.id=m.user_id
WHERE m.buyer_ref IN (SELECT buyer_ref FROM main.market_seats WHERE user_id=?)`, id)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	var out []lockAccount
	for rows.Next() {
		var n string
		if rows.Scan(&n) != nil {
			return nil, ErrAccountLockBinding
		}
		sys, e := ide.SystemUsername(n)
		if e != nil {
			continue
		}
		if v, e := a.lookup(sys); e == nil {
			out = append(out, v)
		}
	}
	return out, rows.Err()
}

// WorkspaceHygiene runs one hygiene action for the seat user's account.
func (a *AccountLocker) WorkspaceHygiene(ctx context.Context, id int64, name, action string, args HygieneArgs, log func(string)) (HygieneResult, error) {
	res := HygieneResult{State: "ok"}
	if a == nil || a.db == nil || id <= 0 || !marketUserRe.MatchString(name) {
		return res, ErrSharedWorkspaceRule
	}
	var dbName, status string
	if e := a.db.QueryRowContext(ctx, `SELECT username,status FROM main.users WHERE id=?`, id).Scan(&dbName, &status); e != nil || dbName != name || status == "deleting" {
		return res, ErrSharedWorkspaceRule
	}
	key, e := buyerKeyOf(ctx, a.db, id)
	if e != nil {
		return res, ErrSharedWorkspaceRule
	}
	if key == "" {
		res.State = "private"
		return res, nil
	}
	if a.effectiveUID() != 0 {
		return res, ErrAccountLockPermission
	}
	gid, e := groupID(sharedws.GroupName(key))
	if e != nil {
		res.State = "private" // not attached yet
		return res, nil
	}
	fs := &sharedws.FS{Runner: a.runner, Log: log}
	dir := fs.Dir(key)
	trash := &wshygiene.Trash{Root: filepath.Join(HygieneTrashRoot, key)}
	cachePath := filepath.Join(trash.Root, "hashcache.json")
	// who: every seat user of the account and every path the folder has
	who := func() (map[uint32]bool, map[uint32]string, []string, error) {
		seats, e := a.seatsOf(ctx, id)
		if e != nil {
			return nil, nil, nil, e
		}
		uids, tags := map[uint32]bool{}, map[uint32]string{}
		dirs := []string{dir}
		for _, s := range seats {
			uids[uint32(s.uid)] = true
			tags[uint32(s.uid)] = seatTag(s.name)
			dirs = append(dirs, filepath.Join(s.home, "workspace"))
		}
		return uids, tags, dirs, nil
	}
	holders := func() ([]wshygiene.Holder, error) {
		uids, tags, dirs, e := who()
		if e != nil {
			return nil, e
		}
		hs, e := wshygiene.Holders(hygieneProcRoot, uids, dirs)
		for i := range hs {
			hs[i].Seat = tags[hs[i].UID]
		}
		return hs, e
	}
	busy := func() bool {
		hs, e := holders()
		return e != nil || len(hs) > 0
	}
	busyState := func() (bool, error) {
		hs, e := holders()
		if e != nil {
			return true, e
		}
		if len(hs) > 0 {
			res.State, res.Holders = "busy", hs
			return true, nil
		}
		return false, nil
	}
	usage := func() {
		res.Used = wshygiene.Usage(dir)
		// the account home counts toward the account's storage (1.0.44)
		res.HomeUse = a.homeManager(nil).Usage(key)
		res.Used += res.HomeUse
		res.TrashUse = trash.Bytes()
		if d, e := wshygiene.DiskOf(dir); e == nil {
			res.Disk = &d
		}
	}
	refusal := func(e error, t wshygiene.Totals) (HygieneResult, error) {
		switch {
		case errors.Is(e, wshygiene.ErrBusy):
			res.State = "busy"
		case errors.Is(e, wshygiene.ErrNeedsConfirm):
			res.State = "needs_confirm"
			res.Totals = &t
		default:
			return res, e
		}
		return res, nil
	}
	switch action {
	case "ws-scan":
		c := wshygiene.LoadCache(cachePath)
		r, e := wshygiene.Scan(dir, c)
		if e != nil {
			return res, e
		}
		if e = mkdirTrash(trash.Root); e == nil {
			_ = c.Save(cachePath)
		}
		res.Report = &r
		usage()
	case "ws-clean":
		if b, e := busyState(); b {
			return res, e
		}
		if e := mkdirTrash(trash.Root); e != nil {
			return res, e
		}
		c := wshygiene.LoadCache(cachePath)
		out, e := wshygiene.Clean(dir, c, trash, wshygiene.CleanRequest{Groups: args.Groups, Keep: args.Keep, Confirm: args.Confirm}, busy)
		if e != nil {
			return refusal(e, out.Totals)
		}
		_ = c.Save(cachePath)
		res.Totals, res.Skipped = &out.Totals, out.Skipped
		logMoved(log, "clean", out.Entries)
		usage()
	case "ws-delete":
		if b, e := busyState(); b {
			return res, e
		}
		if e := mkdirTrash(trash.Root); e != nil {
			return res, e
		}
		out, e := wshygiene.Delete(dir, trash, args.Paths, args.Confirm, busy)
		if e != nil {
			return refusal(e, out.Totals)
		}
		res.Totals, res.Skipped = &out.Totals, out.Skipped
		logMoved(log, "delete", out.Entries)
		usage()
	case "ws-trash":
		ents, e := trash.List()
		if e != nil {
			return res, e
		}
		res.Trash = ents
		usage()
	case "ws-restore":
		p, e := trash.Restore(dir, args.TrashID, nil)
		if e != nil {
			return res, e
		}
		res.Restored = p
		_ = fs.Heal(dir, gid)
		if log != nil {
			log("hygiene restore: 1 file")
		}
		usage()
	case "ws-holders":
		if _, e := busyState(); e != nil {
			return res, e
		}
	case "ws-end":
		// 「关闭这些对话后清理」: the user confirmed in Desktop; only processes
		// that still hold this account's folder (same pid + start) are ended.
		uids, _, dirs, e := who()
		if e != nil {
			return res, e
		}
		n, e := wshygiene.EndHolders(hygieneProcRoot, uids, dirs, args.End, hygieneKill)
		if e != nil {
			return res, e
		}
		res.Ended = n
		if log != nil {
			log("hygiene end: " + itoa(n) + " processes")
		}
	case "ws-usage":
		usage()
	case "ws-purge":
		n, e := trash.Purge()
		if e != nil {
			return res, e
		}
		if n > 0 && log != nil {
			log("hygiene purge: " + itoa(n) + " expired trash entries")
		}
		usage()
	default:
		return res, ErrHygieneAction
	}
	return res, nil
}

// hygieneKill ends one process (tests swap it).
var hygieneKill = func(pid int) error { return syscall.Kill(pid, syscall.SIGTERM) }

// seatTag is the short seat label Desktop shows (mk_<12 hex> -> 6 hex),
// the same tag the migration clash names use.
func seatTag(sysName string) string {
	i := strings.Index(sysName, "mk_")
	if i < 0 || len(sysName) < i+9 {
		return ""
	}
	return sysName[i+3 : i+9]
}

func mkdirTrash(root string) error {
	return wshygiene.MkdirPrivate(HygieneTrashRoot, root)
}

func logMoved(log func(string), what string, ents []wshygiene.Entry) {
	if log == nil {
		return
	}
	paths := make([]string, len(ents))
	for i, e := range ents {
		paths[i] = e.Rel
	}
	b, _ := json.Marshal(wshygiene.ExtCounts(paths)) // extensions only, never names
	log("hygiene " + what + ": " + itoa(len(ents)) + " files to trash " + string(b))
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}
