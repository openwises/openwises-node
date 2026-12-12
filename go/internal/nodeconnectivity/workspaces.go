package connectivity

import (
	"net"
	"regexp"
	"strings"
)

// Workspace report (OpenWises Desktop 0.1.2, owner 2026-11-11; centre
// nodeconfig/workspace.go, contract docs/desktop-api.md §3.3): for each
// main-site seat the SSH address, OS user, workspace folder, the
// fingerprint of the buyer's registered public key and the node's
// readiness codes, plus the SSH server host-key fingerprints. Sent with
// the node-config exchange as "workspaces". Nothing secret.

// Limits of one workspace report.
const (
	NodeConfigMaxWorkspaces = 200
	NodeConfigMaxHostKeys   = 8
)

// HostKey is one SSH server host-key fingerprint.
type HostKey struct {
	Type, SHA256 string
}

// SeatWorkspace is one seat's workspace connection data.
type SeatWorkspace struct {
	SeatRef     string
	Host        string
	Port        int64
	Username    string
	Fingerprint string
	Workspace   string
	Missing     []string
	// Storage (node 1.0.30 web, forwarded from 1.0.32): the account
	// cloud storage; nil = key not sent.
	Storage *SeatStorage
}

// SeatStorage is one account's storage, as the centre parseSeatStorage
// takes it: byte counts 0..2^53, quota 0 = none, level ok|warn|over.
type SeatStorage struct {
	Used, Trash, Quota int64
	Level              string
}

// WorkspaceDisk is the node's workspace file system (centre
// parseWorkspaceDisk): byte counts 0..2^53, free <= total.
type WorkspaceDisk struct {
	Total, Free int64
	NearlyFull  bool
}

const wsMaxBytes = int64(1) << 53

func wsBytesOK(v ...int64) bool {
	for _, n := range v {
		if n < 0 || n > wsMaxBytes {
			return false
		}
	}
	return true
}

// Valid reports whether the centre accepts st.
func (st *SeatStorage) Valid() bool {
	return st != nil && wsBytesOK(st.Used, st.Trash, st.Quota) && (st.Level == "ok" || st.Level == "warn" || st.Level == "over")
}

// Valid reports whether the centre accepts d.
func (d *WorkspaceDisk) Valid() bool {
	return d != nil && wsBytesOK(d.Total, d.Free) && d.Free <= d.Total
}

// SeatWorkspaces is one report.
type SeatWorkspaces struct {
	HostKeys []HostKey
	Seats    []SeatWorkspace
	Disk     *WorkspaceDisk // nil = key not sent
}

var (
	wsHostKeyTypes = map[string]bool{"ssh-ed25519": true, "ecdsa-sha2-nistp256": true, "ecdsa-sha2-nistp384": true,
		"ecdsa-sha2-nistp521": true, "ssh-rsa": true}
	wsFingerprintRe = regexp.MustCompile(`^SHA256:[A-Za-z0-9+/]{43}$`)
	wsUserRe        = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,63}$`)
	wsLabelRe       = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)
	wsPathRe        = regexp.MustCompile(`^(/[A-Za-z0-9._-]{1,64}){1,8}$`)
	wsMissing       = map[string]bool{"account_inactive": true, "account_expired": true, "ssh_not_allowed": true, "ssh_not_configured": true,
		"ssh_account_not_ready": true, "ssh_public_key_missing": true, "platform_url_not_configured": true}
)

func wsHostOK(v string) bool {
	if v == "" || net.ParseIP(v) != nil {
		return true
	}
	if len(v) > 253 {
		return false
	}
	for _, l := range strings.Split(v, ".") {
		if !wsLabelRe.MatchString(l) {
			return false
		}
	}
	return true
}

// ValidSeatWorkspaces reports whether w may be sent (the centre's rules).
func ValidSeatWorkspaces(w *SeatWorkspaces) bool {
	if w == nil || len(w.HostKeys) > NodeConfigMaxHostKeys || len(w.Seats) > NodeConfigMaxWorkspaces {
		return false
	}
	if w.Disk != nil && !w.Disk.Valid() {
		return false
	}
	for _, k := range w.HostKeys {
		if !wsHostKeyTypes[k.Type] || !wsFingerprintRe.MatchString(k.SHA256) {
			return false
		}
	}
	seen := map[string]bool{}
	for _, s := range w.Seats {
		if !seatRefRe.MatchString(s.SeatRef) || seen[s.SeatRef] || !wsHostOK(s.Host) || s.Port < 0 || s.Port > 65535 ||
			(s.Username != "" && !wsUserRe.MatchString(s.Username)) || (s.Fingerprint != "" && !wsFingerprintRe.MatchString(s.Fingerprint)) ||
			(s.Workspace != "" && (!wsPathRe.MatchString(s.Workspace) || strings.Contains(s.Workspace+"/", "/../") || strings.Contains(s.Workspace+"/", "/./"))) ||
			len(s.Missing) > 8 || (s.Storage != nil && !s.Storage.Valid()) {
			return false
		}
		seen[s.SeatRef] = true
		dup := map[string]bool{}
		for _, m := range s.Missing {
			if !wsMissing[m] || dup[m] {
				return false
			}
			dup[m] = true
		}
	}
	return true
}

func (w *SeatWorkspaces) payload() map[string]any {
	keys := []any{}
	for _, k := range w.HostKeys {
		keys = append(keys, map[string]any{"type": k.Type, "sha256": k.SHA256})
	}
	seats := []any{}
	for _, s := range w.Seats {
		missing := []any{}
		for _, m := range s.Missing {
			missing = append(missing, m)
		}
		seat := map[string]any{"seat_ref": s.SeatRef,
			"ssh":                    map[string]any{"host": s.Host, "port": s.Port, "username": s.Username},
			"public_key_fingerprint": s.Fingerprint, "workspace": s.Workspace, "missing": missing}
		if s.Storage != nil {
			seat["storage"] = map[string]any{"used": s.Storage.Used, "trash": s.Storage.Trash, "quota": s.Storage.Quota, "level": s.Storage.Level}
		}
		seats = append(seats, seat)
	}
	out := map[string]any{"host_keys": keys, "seats": seats}
	if w.Disk != nil {
		out["disk"] = map[string]any{"total": w.Disk.Total, "free": w.Disk.Free, "nearly_full": w.Disk.NearlyFull}
	}
	return out
}
