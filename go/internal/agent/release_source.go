package agent

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"

	"openwises/platform/internal/nodeconnectivity"
)

// Node version and automatic update report (owner 2026-11-14 「做自动更新」).
//
// The version is the VERSION file of the release this agent runs from
// (/opt/openwises/releases/<v>/bin/openwises-agent -> ../VERSION); a hand
// installed agent without one reports nothing. The update result is
// <data dir>/node-update/status.json, written (as the service account)
// by the root updater node.sh --auto-update:
//
//	{"schema_version":1,"auto_update":true,"current":"1.0.5",...,
//	 "last":{"result":"updated","from":"1.0.4","to":"1.0.5","at":N,"reason":""}}
//
// where <data dir> is the parent of orders_dir.

// NodeReleaseSource returns the reader the orders sync sends as
// "node_release" (nil result = nothing to send).
func NodeReleaseSource(ordersDir string) func() *connectivity.NodeRelease {
	exe, err := os.Executable()
	if err != nil {
		return func() *connectivity.NodeRelease { return nil }
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	versionFile := filepath.Join(filepath.Dir(filepath.Dir(exe)), "VERSION")
	statusFile := filepath.Join(filepath.Dir(ordersDir), "node-update", "status.json")
	return func() *connectivity.NodeRelease { return readNodeRelease(versionFile, statusFile) }
}

func readNodeRelease(versionFile, statusFile string) *connectivity.NodeRelease {
	raw, err := readLimited(versionFile, 64)
	if err != nil {
		return nil
	}
	r := &connectivity.NodeRelease{Version: strings.TrimSpace(string(raw)), AutoUpdate: true}
	if st, err := readLimited(statusFile, 8192); err == nil {
		var d struct {
			SchemaVersion int   `json:"schema_version"`
			AutoUpdate    *bool `json:"auto_update"`
			Last          *struct {
				Result string `json:"result"`
				From   string `json:"from"`
				To     string `json:"to"`
				At     int64  `json:"at"`
				Reason string `json:"reason"`
			} `json:"last"`
		}
		if json.NewDecoder(bytes.NewReader(st)).Decode(&d) == nil && d.SchemaVersion == 1 {
			if d.AutoUpdate != nil {
				r.AutoUpdate = *d.AutoUpdate
			}
			if l := d.Last; l != nil {
				r.Last = &connectivity.NodeUpdateResult{Result: l.Result, From: l.From, To: l.To, At: l.At, Reason: l.Reason}
				if !connectivity.ValidNodeRelease(r) {
					r.Last = nil
				}
			}
		}
	}
	if !connectivity.ValidNodeRelease(r) {
		return nil
	}
	return r
}
