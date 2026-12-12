package nodeconfig

// workspace.go — the cloud workspace of each main-site seat, as the node
// reports it (OpenWises Desktop 0.1.2, owner 2026-11-11; contract
// docs/desktop-api.md §3.3). A main-site seat has its own node-local
// account; the node's instance web writes, for each such seat, how to
// reach that account's workspace over SSH, and the agent forwards it in
// the node-config exchange (optional key "workspaces"):
//
//	"workspaces":{
//	  "host_keys":[{"type":"ssh-ed25519","sha256":"SHA256:<43 base64>"}],
//	  "seats":[{"seat_ref":"sco_<32 hex>",
//	    "ssh":{"host":"ssh.node.example","port":22,"username":"u_mk_0123456789ab"},
//	    "public_key_fingerprint":"SHA256:…" | "",
//	    "workspace":"/home/u_mk_0123456789ab/workspace" | "",
//	    "missing":["ssh_public_key_missing", …]}]}
//
// The report is validated strictly as a whole; a malformed one is
// ignored (the rest of the exchange still applies). Only seats that the
// centre bound to the reporting instance are stored
// (seat_market.instance_id), so a node can never write another node's or
// another buyer's row. Nothing here is secret: no key, password or
// private key leaves the node.

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net"
	"regexp"
	"strings"
)

// WorkspaceSchema is the additive DDL (applied with Schema).
var WorkspaceSchema = []string{
	`CREATE TABLE IF NOT EXISTS node_seat_workspace(seat_ref TEXT PRIMARY KEY,instance_id TEXT NOT NULL,doc TEXT NOT NULL,updated INTEGER NOT NULL)`,
	`CREATE TABLE IF NOT EXISTS node_ssh_host_keys(instance_id TEXT PRIMARY KEY,keys TEXT NOT NULL,updated INTEGER NOT NULL)`,
}

func init() { Schema = append(Schema, WorkspaceSchema...) }

// WorkspaceFresh is how long a workspace report counts as current.
const WorkspaceFresh = 30 * 60

// MaxRequestBody is the body limit of the node-config exchange (usage
// and workspace reports of up to 200 seats; other native routes keep
// 12 KiB).
const MaxRequestBody = 131072

// Limits of one report.
const (
	MaxWorkspaceSeats = 200
	MaxHostKeys       = 8
	maxMissing        = 8
)

// HostKey is one SSH server host key fingerprint.
type HostKey struct {
	Type   string `json:"type"`
	SHA256 string `json:"sha256"`
}

// SeatWorkspace is one seat's workspace connection data.
type SeatWorkspace struct {
	SeatRef     string   `json:"-"`
	Host        string   `json:"host"`
	Port        int64    `json:"port"`
	Username    string   `json:"username"`
	Fingerprint string   `json:"public_key_fingerprint"`
	Workspace   string   `json:"workspace"`
	Missing     []string `json:"missing"`
	// Storage is the account storage on the node (node 1.0.30; nil =
	// not reported).
	Storage *SeatStorage `json:"storage,omitempty"`
}

// Workspaces is one validated report.
type Workspaces struct {
	HostKeys []HostKey
	Seats    []SeatWorkspace
	// Disk is the node workspace file system (node 1.0.30; nil = not
	// reported).
	Disk *WorkspaceDisk
}

// WorkspaceMissing are the node's readiness codes (desktop profile).
var WorkspaceMissing = map[string]bool{
	"account_inactive": true, "account_expired": true, "ssh_not_allowed": true, "ssh_not_configured": true,
	"ssh_account_not_ready": true, "ssh_public_key_missing": true, "platform_url_not_configured": true,
}

var (
	hostKeyTypes = map[string]bool{"ssh-ed25519": true, "ecdsa-sha2-nistp256": true, "ecdsa-sha2-nistp384": true,
		"ecdsa-sha2-nistp521": true, "ssh-rsa": true}
	fingerprintRe = regexp.MustCompile(`^SHA256:[A-Za-z0-9+/]{43}$`)
	sysUserRe     = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,63}$`)
	dnsLabelRe    = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)
	workspaceRe   = regexp.MustCompile(`^(/[A-Za-z0-9._-]{1,64}){1,8}$`)
)

// ValidSSHHost accepts an IP address or a DNS name ("" = not configured).
func ValidSSHHost(v string) bool {
	if v == "" {
		return true
	}
	if net.ParseIP(v) != nil {
		return true
	}
	if len(v) > 253 {
		return false
	}
	for _, l := range strings.Split(v, ".") {
		if !dnsLabelRe.MatchString(l) {
			return false
		}
	}
	return true
}

func exactKeys(m map[string]any, keys ...string) bool {
	if len(m) != len(keys) {
		return false
	}
	for _, k := range keys {
		if _, ok := m[k]; !ok {
			return false
		}
	}
	return true
}

func parseWorkspaces(v any) (*Workspaces, bool) {
	obj, ok := v.(map[string]any)
	_, hasDisk := obj["disk"]
	if !ok || (!exactKeys(obj, "host_keys", "seats") && !(hasDisk && exactKeys(obj, "host_keys", "seats", "disk"))) {
		return nil, false
	}
	keys, ok1 := obj["host_keys"].([]any)
	seats, ok2 := obj["seats"].([]any)
	if !ok1 || !ok2 || len(keys) > MaxHostKeys || len(seats) > MaxWorkspaceSeats {
		return nil, false
	}
	out := &Workspaces{HostKeys: []HostKey{}, Seats: []SeatWorkspace{}}
	if hasDisk {
		d, ok := parseWorkspaceDisk(obj["disk"])
		if !ok {
			return nil, false
		}
		out.Disk = d
	}
	for _, raw := range keys {
		k, ok := raw.(map[string]any)
		if !ok || !exactKeys(k, "type", "sha256") {
			return nil, false
		}
		typ, ok1 := k["type"].(string)
		fp, ok2 := k["sha256"].(string)
		if !ok1 || !ok2 || !hostKeyTypes[typ] || !fingerprintRe.MatchString(fp) {
			return nil, false
		}
		out.HostKeys = append(out.HostKeys, HostKey{Type: typ, SHA256: fp})
	}
	seen := map[string]bool{}
	for _, raw := range seats {
		s, ok := raw.(map[string]any)
		_, hasStorage := s["storage"]
		if !ok || (!exactKeys(s, "seat_ref", "ssh", "public_key_fingerprint", "workspace", "missing") &&
			!(hasStorage && exactKeys(s, "seat_ref", "ssh", "public_key_fingerprint", "workspace", "missing", "storage"))) {
			return nil, false
		}
		var storage *SeatStorage
		if hasStorage {
			st, ok := parseSeatStorage(s["storage"])
			if !ok {
				return nil, false
			}
			storage = st
		}
		ref, _ := s["seat_ref"].(string)
		ssh, okS := s["ssh"].(map[string]any)
		fp, okF := s["public_key_fingerprint"].(string)
		ws, okW := s["workspace"].(string)
		missing, okM := s["missing"].([]any)
		if !seatRefRe.MatchString(ref) || seen[ref] || !okS || !okF || !okW || !okM || !exactKeys(ssh, "host", "port", "username") ||
			len(missing) > maxMissing || (fp != "" && !fingerprintRe.MatchString(fp)) || (ws != "" && !workspaceRe.MatchString(ws)) ||
			strings.Contains(ws, "/../") || strings.HasSuffix(ws, "/..") || strings.Contains(ws, "/./") {
			return nil, false
		}
		seen[ref] = true
		host, okH := ssh["host"].(string)
		port, okP := asInt(ssh["port"])
		user, okU := ssh["username"].(string)
		if !okH || !okP || !okU || !ValidSSHHost(host) || port < 0 || port > 65535 || (user != "" && !sysUserRe.MatchString(user)) {
			return nil, false
		}
		sw := SeatWorkspace{SeatRef: ref, Host: host, Port: port, Username: user, Fingerprint: fp, Workspace: ws, Missing: []string{}, Storage: storage}
		dup := map[string]bool{}
		for _, m := range missing {
			code, ok := m.(string)
			if !ok || !WorkspaceMissing[code] || dup[code] {
				return nil, false
			}
			dup[code] = true
			sw.Missing = append(sw.Missing, code)
		}
		out.Seats = append(out.Seats, sw)
	}
	return out, true
}

// recordWorkspaces stores the report's seats bound to this instance and
// the instance's host keys.
func recordWorkspaces(c ChannelConn, req *Request, now int64) error {
	if req.Workspaces == nil {
		return nil
	}
	keys, _ := json.Marshal(req.Workspaces.HostKeys)
	if _, err := c.Exec(`INSERT INTO node_ssh_host_keys(instance_id,keys,updated) VALUES(?,?,?)
ON CONFLICT(instance_id) DO UPDATE SET keys=excluded.keys,updated=excluded.updated`, req.InstanceID, string(keys), now); err != nil {
		return err
	}
	for _, w := range req.Workspaces.Seats {
		rows, err := c.Query(`SELECT instance_id FROM seat_market WHERE seat_ref=?`, w.SeatRef)
		if err != nil {
			if missingTable(err) {
				return nil
			}
			return err
		}
		if len(rows) != 1 || rows[0].Str("instance_id") != req.InstanceID {
			continue
		}
		doc, _ := json.Marshal(w)
		if _, err := c.Exec(`INSERT INTO node_seat_workspace(seat_ref,instance_id,doc,updated) VALUES(?,?,?,?)
ON CONFLICT(seat_ref) DO UPDATE SET instance_id=excluded.instance_id,doc=excluded.doc,updated=excluded.updated`, w.SeatRef, req.InstanceID, string(doc), now); err != nil {
			return err
		}
	}
	return nil
}

// WorkspaceReport is the stored workspace of one seat.
type WorkspaceReport struct {
	Workspace SeatWorkspace
	HostKeys  []HostKey
	Updated   int64
}

// SeatWorkspaceOf returns the stored workspace of seat on instance (nil
// when never reported; the caller applies WorkspaceFresh). A row stored
// for another instance is not returned.
func (s *Service) SeatWorkspaceOf(seat, instance string) (*WorkspaceReport, error) {
	var doc string
	var updated int64
	err := s.DB.QueryRow(`SELECT doc,updated FROM node_seat_workspace WHERE seat_ref=? AND instance_id=?`, seat, instance).Scan(&doc, &updated)
	if err != nil {
		if isNoRows(err) || missingTable(err) {
			return nil, nil
		}
		return nil, err
	}
	r := &WorkspaceReport{Updated: updated, HostKeys: []HostKey{}}
	if json.Unmarshal([]byte(doc), &r.Workspace) != nil {
		return nil, nil
	}
	r.Workspace.SeatRef = seat
	if r.Workspace.Missing == nil {
		r.Workspace.Missing = []string{}
	}
	var keys string
	if err := s.DB.QueryRow(`SELECT keys FROM node_ssh_host_keys WHERE instance_id=?`, instance).Scan(&keys); err == nil {
		_ = json.Unmarshal([]byte(keys), &r.HostKeys)
	} else if !isNoRows(err) && !missingTable(err) {
		return nil, err
	}
	return r, nil
}

// HasWorkspace reports, per seat ref, whether a current workspace report
// is on hand.
func (s *Service) HasWorkspace(refs []string) map[string]bool {
	out := map[string]bool{}
	for _, ref := range refs {
		var updated int64
		if err := s.DB.QueryRow(`SELECT updated FROM node_seat_workspace WHERE seat_ref=?`, ref).Scan(&updated); err == nil && s.now()-updated <= WorkspaceFresh {
			out[ref] = true
		}
	}
	return out
}

// SeatUsageAt is SeatUsageOf with each report's time.
func (s *Service) SeatUsageAt(refs []string) (map[string]map[string]UsagePct, map[string]int64) {
	out, at := map[string]map[string]UsagePct{}, map[string]int64{}
	for _, ref := range refs {
		var raw string
		var updated int64
		if err := s.DB.QueryRow(`SELECT usage,updated FROM node_seat_usage WHERE seat_ref=?`, ref).Scan(&raw, &updated); err != nil {
			continue
		}
		if s.now()-updated > UsageFresh {
			continue
		}
		m := map[string]UsagePct{}
		if json.Unmarshal([]byte(raw), &m) == nil && len(m) > 0 {
			out[ref], at[ref] = m, updated
		}
	}
	return out, at
}

// SeatUsageStates is the per-family usage state each seat's node reported
// with its latest fresh usage (missing seat = not reported).
func (s *Service) SeatUsageStates(refs []string) map[string]map[string]string {
	out := map[string]map[string]string{}
	for _, ref := range refs {
		var raw string
		var updated int64
		if err := s.DB.QueryRow(`SELECT usage_state,updated FROM node_seat_usage WHERE seat_ref=?`, ref).Scan(&raw, &updated); err != nil || raw == "" || s.now()-updated > UsageFresh {
			continue
		}
		m := map[string]string{}
		if json.Unmarshal([]byte(raw), &m) == nil && len(m) > 0 {
			out[ref] = m
		}
	}
	return out
}

func isNoRows(err error) bool { return errors.Is(err, sql.ErrNoRows) }
