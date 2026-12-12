package nodealerts

// DISK (go-centre-94, node 1.0.30): a node whose workspace file system is
// nearly full (less than 5 % or less than 2 GiB free, as the node reports
// it in its workspace report; nodeconfig node_ws_disk) is an admin alert
// 「节点磁盘快满」.
//
//   - Since = the start of the nearly-full episode (node_ws_disk.since),
//     Detail = "<free bytes>/<total bytes>".
//   - One alert per node while it stays nearly full; it clears when the
//     node reports nearly_full false. Administrators only (the node owner
//     already sees a red line on the node admin page). Nothing is deleted.

import (
	"database/sql"
	"regexp"
	"strconv"
	"strings"
)

// KindDiskFull is the alert kind of a nearly full node disk.
const KindDiskFull = "disk_nearly_full"

var diskDetailRe = regexp.MustCompile(`^[0-9]{1,16}/[0-9]{1,16}$`)

// diskNearlyFull maps instance -> (free/total, since). A missing table
// reads as none.
func diskNearlyFull(db *sql.DB) map[string]failure {
	out := map[string]failure{}
	rows, err := db.Query(`SELECT instance_id,free,total,since FROM node_ws_disk WHERE nearly_full=1`)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var iid string
		var free, total, since int64
		if rows.Scan(&iid, &free, &total, &since) == nil {
			out[iid] = failure{code: strconv.FormatInt(free, 10) + "/" + strconv.FormatInt(total, 10), first: since}
		}
	}
	return out
}

// DiskDetail splits an alert detail into free and total bytes.
func DiskDetail(d string) (free, total int64, ok bool) {
	if !diskDetailRe.MatchString(d) {
		return 0, 0, false
	}
	a, b, _ := strings.Cut(d, "/")
	free, _ = strconv.ParseInt(a, 10, 64)
	total, _ = strconv.ParseInt(b, 10, 64)
	return free, total, true
}

// DiskFullText is the bilingual alert line (en, zh).
func DiskFullText() (en, zh string) {
	return "The cloud workspace disk of this node is nearly full. Nothing is deleted automatically; ask the owner to free space or add disk.",
		"此节点的云端工作区磁盘快满了。系统不会自动删除任何文件；请联系节点主人清理或扩容。"
}
