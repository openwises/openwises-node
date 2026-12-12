package agent

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"openwises/platform/internal/nodeconnectivity"
)

// 「立即检查」 from the centre (node 1.0.14, agreed with the centre):
//
// The node-config exchange sends "caps":["update_check"] when this node
// has a root updater that can act on <data dir>/node-update/check-now
// (status.json written by node.sh says "installed":true: a native node,
// or a container host whose timer and path unit watch the volume). While
// an admin asked for a check, the centre's document carries
// "update_check":{"at":N}. When N is newer than the last one handled the
// agent leaves check-now, exactly like the node admin's own button, and
// records N in update-check.json:
//
//	<data dir>/node-update/check-now          agent or web; the root path
//	                                          unit starts the check
//	<data dir>/node-update/update-check.json  agent: {"schema_version":1,"at":N}

const (
	updateStatusName = "status.json"
	updateCheckName  = "update-check.json"
	updateCheckNow   = "check-now"
)

// updateCheckCaps returns the caps to send (nil = none).
func (s *OrdersSync) updateCheckCaps() []string {
	if s.UpdateDir == "" {
		return nil
	}
	raw, err := readLimited(filepath.Join(s.UpdateDir, updateStatusName), 8192)
	if err != nil {
		return nil
	}
	var d struct {
		SchemaVersion int  `json:"schema_version"`
		Installed     bool `json:"installed"`
	}
	if json.NewDecoder(bytes.NewReader(raw)).Decode(&d) != nil || d.SchemaVersion != 1 || !d.Installed {
		return nil
	}
	return []string{connectivity.CapUpdateCheck}
}

// lastUpdateCheck reads the last handled at (0 = none).
func (s *OrdersSync) lastUpdateCheck() int64 {
	raw, err := readLimited(filepath.Join(s.UpdateDir, updateCheckName), 4096)
	if err != nil {
		return 0
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var d struct {
		SchemaVersion int   `json:"schema_version"`
		At            int64 `json:"at"`
	}
	if dec.Decode(&d) != nil || d.SchemaVersion != 1 || d.At < 0 {
		return 0
	}
	return d.At
}

// handleUpdateCheck leaves check-now once per centre request. check-now
// is written before the at is recorded: a crash in between repeats one
// check, never loses one.
func (s *OrdersSync) handleUpdateCheck(at int64) {
	if s.UpdateDir == "" || at <= s.lastUpdateCheck() {
		return
	}
	if st, err := os.Stat(s.UpdateDir); err != nil || !st.IsDir() {
		return
	}
	now := time.Now().UTC().Format(time.RFC3339) + "\n"
	if writePrivateIn(s.UpdateDir, updateCheckNow, []byte(now)) != nil {
		return
	}
	_ = writePrivateIn(s.UpdateDir, updateCheckName,
		[]byte(`{"schema_version":1,"at":`+strconv.FormatInt(at, 10)+"}\n"))
}

// writePrivateIn writes dir/name as 0600 through a temp file and rename.
func writePrivateIn(dir, name string, data []byte) error {
	tmp, err := os.CreateTemp(dir, ".agent-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), filepath.Join(dir, name))
}
