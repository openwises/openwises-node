package modproxy

import (
	"bufio"
	"context"
	"database/sql"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/user"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Workspace-only API access (owner 2026-11-11, setting 「只允许在工作区内调用
// API」): an API key is accepted only for requests made from its user's own
// cloud workspace, so users in unsupported regions never call the API from
// their own computers. A workspace is the user's Linux account on this
// server (<prefix><username>, as SSH and the IDE use); a request is from it
// when its TCP connection is local to this server and the connecting socket
// is owned by that account (read from /proc/net/tcp, no privileges needed).
//
// The setting lives in kv_store "api_workspace_only": off | report | enforce.
// Absent means report: every request is classified and non-workspace
// callers are counted (api_origin_counts) and logged, nothing is refused.
// enforce refuses them with WorkspaceOnlyMessage.

// WorkspaceOnlyKey is the kv_store key of the setting.
const WorkspaceOnlyKey = "api_workspace_only"

// Setting values.
const (
	WorkspaceOnlyOff     = "off"
	WorkspaceOnlyReport  = "report"
	WorkspaceOnlyEnforce = "enforce"
	// WorkspaceOnlyDefault is the value when the setting was never saved:
	// on, in report-only state (owner 2026-11-11).
	WorkspaceOnlyDefault = WorkspaceOnlyReport
)

// WorkspaceOnlyMessage is the refusal shown to API clients.
const WorkspaceOnlyMessage = "请在你的云端工作区内调用 API。 / Please call the API from inside your cloud workspace."

// Origins of an API request.
const (
	// OriginWorkspace: from the key owner's own workspace account.
	OriginWorkspace = "workspace"
	// OriginOtherAccount: from this server, but a socket of another account
	// (another user's workspace, or an account that is no workspace).
	OriginOtherAccount = "other_account"
	// OriginServerPublic: through the public entry from this server's own
	// public address (a workspace still using the public URL; it cannot be
	// tied to one account).
	OriginServerPublic = "server_public"
	// OriginExternal: from anywhere else (a user's own computer).
	OriginExternal = "external"
)

// OriginSchema is the external-caller counter table, created on first use
// (it is not part of the verified proxy schema).
const OriginSchema = `CREATE TABLE IF NOT EXISTS api_origin_counts (
    user_id INTEGER NOT NULL,
    key_fp TEXT NOT NULL,
    origin TEXT NOT NULL,
    day INTEGER NOT NULL,
    requests INTEGER NOT NULL,
    refused INTEGER NOT NULL DEFAULT 0,
    last_at INTEGER NOT NULL,
    last_country TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (user_id, key_fp, origin, day))`

// workspaceOnlyMode reads the setting with the KV TTL of the moderation mode.
func (p *Proxy) workspaceOnlyMode(ctx context.Context) string {
	p.wsMu.Lock()
	defer p.wsMu.Unlock()
	if p.wsAt != 0 && p.nowF()-p.wsAt <= p.cfg.KVTTL {
		return p.wsMode
	}
	v, ok, err := (KV{DB: p.db, Cipher: p.cipher}).Get(ctx, WorkspaceOnlyKey)
	if err != nil {
		if p.wsMode == "" {
			p.wsMode = WorkspaceOnlyDefault
		}
		return p.wsMode // keep the last known value on a read error
	}
	v = strings.ToLower(strings.TrimSpace(v))
	switch {
	case !ok:
		v = WorkspaceOnlyDefault
	case v != WorkspaceOnlyOff && v != WorkspaceOnlyReport && v != WorkspaceOnlyEnforce:
		v = WorkspaceOnlyReport // unknown value: count, never refuse by surprise
	}
	p.wsMode, p.wsAt = v, p.nowF()
	return v
}

// ResetWorkspaceOnlyCache forces the next request to re-read the setting.
func (p *Proxy) ResetWorkspaceOnlyCache() { p.wsMu.Lock(); p.wsAt = 0; p.wsMu.Unlock() }

func addrPort(s string) (netip.AddrPort, bool) {
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), true
}

// Seat network namespaces (node 1.0.43, docs/seat-netns-plan.md): a seat's
// 127.0.0.1:3427 is DNATed from its own namespace to this proxy, so its
// requests arrive from its veth address in SeatNetnsPool (masqueraded seat
// end) at a loopback address. Only seats are in the pool (the seat guard
// assigns it, rp_filter keeps a seat to its own address); the guard writes
// "<seat address> <uid>" lines to SeatNetnsPeersFile.
var (
	SeatNetnsPool      = netip.MustParsePrefix("10.254.0.0/16")
	SeatNetnsPeersFile = "/run/openwises-seat/netns-peers"
)

// seatNetnsPeer reports a request from a seat's namespace.
func seatNetnsPeer(remote, local netip.AddrPort) bool {
	return SeatNetnsPool.Contains(remote.Addr()) && local.IsValid() && local.Addr().IsLoopback()
}

// seatNetnsUID is the seat account behind a pool address (peers file).
func seatNetnsUID(addr netip.Addr) (int, bool) {
	fh, err := os.Open(SeatNetnsPeersFile)
	if err != nil {
		return 0, false
	}
	defer fh.Close()
	sc := bufio.NewScanner(fh)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) != 2 {
			continue
		}
		a, err := netip.ParseAddr(f[0])
		if err != nil || a != addr {
			continue
		}
		uid, err := strconv.Atoi(f[1])
		return uid, err == nil && uid > 0
	}
	return 0, false
}

// localPeer reports whether the request's TCP peer is on this server: a
// loopback address, the address the proxy itself listens on, or a seat's
// network namespace (1.0.43).
func localPeer(r *http.Request) (remote, local netip.AddrPort, ok bool) {
	remote, ok = addrPort(r.RemoteAddr)
	if !ok {
		return
	}
	la, _ := r.Context().Value(http.LocalAddrContextKey).(net.Addr)
	if la != nil {
		local, _ = addrPort(la.String())
	}
	if remote.Addr().IsLoopback() || (local.IsValid() && local.Addr() == remote.Addr()) || seatNetnsPeer(remote, local) {
		return remote, local, true
	}
	return remote, local, false
}

// ProcPeerAccount returns the account owning the local socket connected to
// us from remote: the /proc/net/tcp(6) entry whose local end is remote and
// whose remote end is our listening address; for a seat's network
// namespace (1.0.43) the seat the guard assigned that address to.
func ProcPeerAccount(remote, local netip.AddrPort) (string, bool) {
	if seatNetnsPeer(remote, local) {
		// the socket lives in the seat's namespace: the guard's peers file
		uid, ok := seatNetnsUID(remote.Addr())
		if !ok {
			return "", false
		}
		u, err := user.LookupId(strconv.Itoa(uid))
		if err != nil {
			return "", false
		}
		return u.Username, true
	}
	for _, f := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		if uid, ok := procSocketUID(f, remote, local); ok {
			u, err := user.LookupId(strconv.Itoa(uid))
			if err != nil {
				return "", false
			}
			return u.Username, true
		}
	}
	return "", false
}

// procHex is the /proc/net/tcp spelling of an address:port.
func procHex(ap netip.AddrPort, v6 bool) string {
	a := ap.Addr()
	var b []byte
	if v6 {
		x := a.As16() // IPv4 as ::ffff:a.b.c.d, as the kernel lists it
		// four little-endian 32-bit words
		for i := 0; i < 16; i += 4 {
			b = append(b, x[i+3], x[i+2], x[i+1], x[i])
		}
	} else {
		if !a.Is4() {
			return ""
		}
		x := a.As4()
		b = []byte{x[3], x[2], x[1], x[0]}
	}
	return strings.ToUpper(hex.EncodeToString(b)) + ":" + fmt.Sprintf("%04X", ap.Port())
}

func procSocketUID(file string, remote, local netip.AddrPort) (int, bool) {
	fh, err := os.Open(file)
	if err != nil {
		return 0, false
	}
	defer fh.Close()
	v6 := strings.HasSuffix(file, "6")
	want := procHex(remote, v6)
	if want == "" {
		return 0, false
	}
	wantPeer := ""
	if local.IsValid() {
		wantPeer = procHex(local, v6)
	}
	sc := bufio.NewScanner(fh)
	sc.Scan() // header
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 8 || f[1] != want || (wantPeer != "" && f[2] != wantPeer) {
			continue
		}
		uid, err := strconv.Atoi(f[7])
		return uid, err == nil
	}
	return 0, false
}

// relayAccount reports whether a local socket owner is a front of this
// proxy rather than a workspace: root (cloudflared on a hosted node reaches
// the proxy from the docker bridge as root), the account this proxy runs as
// (a node's instance web relays /v1 from 127.0.0.1 as that account) and
// MODPROXY_RELAY_ACCOUNTS.
func (p *Proxy) relayAccount(owner string) bool {
	if owner == "" {
		return false
	}
	if owner == "root" || owner == selfAccount() {
		return true
	}
	for _, a := range p.cfg.RelayAccounts {
		if a == owner {
			return true
		}
	}
	return false
}

var (
	selfOnce sync.Once
	selfName string
)

func selfAccount() string {
	selfOnce.Do(func() {
		if u, err := user.Current(); err == nil {
			selfName = u.Username
		}
	})
	return selfName
}

// classifyOrigin places one authenticated API request of uid.
//
// A local TCP peer is the key owner's workspace only when the connecting
// socket belongs to <prefix><username>. Other local peers are either the
// public entry relaying a client from elsewhere (the tunnel connector, or a
// node's instance web relaying /v1: a request carrying Cf-Connecting-Ip, or
// a socket of a relay account) or another account on this server.
func (p *Proxy) classifyOrigin(ctx context.Context, r *http.Request, uid int64) string {
	cf := strings.TrimSpace(r.Header.Get("Cf-Connecting-Ip"))
	if remote, local, ok := localPeer(r); ok {
		var name string
		if err := p.db.QueryRowContext(ctx, "SELECT username FROM users WHERE id=?", uid).Scan(&name); err != nil {
			return OriginOtherAccount
		}
		prefix := p.cfg.WorkspaceUserPrefix
		if prefix == "" {
			prefix = "u_"
		}
		owner, ok := p.PeerAccount(remote, local)
		if ok && name != "" && owner == prefix+name {
			return OriginWorkspace
		}
		if cf == "" && !(ok && p.relayAccount(owner)) {
			return OriginOtherAccount
		}
		// relayed from the public entry: the client is wherever the tunnel says
	}
	if ip := cf; ip != "" {
		if a, err := netip.ParseAddr(ip); err == nil {
			for _, n := range p.cfg.ServerPublicIPs {
				if n == a.Unmap() {
					return OriginServerPublic
				}
			}
		}
	}
	return OriginExternal
}

// originGate applies the workspace-only setting to an authenticated API
// request; it reports true when a refusal was written.
func (p *Proxy) originGate(w http.ResponseWriter, r *http.Request, uid int64, keyFP string) bool {
	ctx := r.Context()
	mode := p.workspaceOnlyMode(ctx)
	if mode == WorkspaceOnlyOff {
		return false
	}
	origin := p.classifyOrigin(ctx, r, uid)
	if origin == OriginWorkspace {
		return false
	}
	refuse := mode == WorkspaceOnlyEnforce
	p.origins.add(uid, keyFP, origin, refuse, p.Now(), strings.TrimSpace(r.Header.Get("Cf-Ipcountry")))
	p.flushOrigins(ctx, false)
	if refuse {
		writeJSON(w, 403, errorJSON(WorkspaceOnlyMessage, "permission_error"), hdr{"X-Should-Retry", "false"})
		return true
	}
	return false
}

type originKey struct {
	uid    int64
	keyFP  string
	origin string
	day    int64
}

type originAgg struct {
	requests, refused int64
	lastAt            int64
	country           string
}

// originCounter aggregates non-workspace requests in memory between
// flushes, so counting adds no database write per request.
type originCounter struct {
	mu      sync.Mutex
	pending map[originKey]*originAgg
	flushed time.Time
}

func (c *originCounter) add(uid int64, keyFP, origin string, refused bool, now time.Time, country string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.pending == nil {
		c.pending = map[originKey]*originAgg{}
	}
	k := originKey{uid, keyFP, origin, now.UTC().Unix() / 86400}
	a := c.pending[k]
	if a == nil {
		a = &originAgg{}
		c.pending[k] = a
	}
	a.requests++
	if refused {
		a.refused++
	}
	a.lastAt = now.Unix()
	if len(country) == 2 {
		a.country = strings.ToUpper(country)
	}
}

// originFlushEvery bounds how long counts stay in memory only.
const originFlushEvery = 15 * time.Second

// FlushOrigins writes pending external-caller counts (call on shutdown).
func (p *Proxy) FlushOrigins(ctx context.Context) error { return p.flushOrigins(ctx, true) }

func (p *Proxy) flushOrigins(ctx context.Context, force bool) error {
	c := &p.origins
	c.mu.Lock()
	now := p.Now()
	if len(c.pending) == 0 || (!force && now.Sub(c.flushed) < originFlushEvery) {
		c.mu.Unlock()
		return nil
	}
	batch := c.pending
	c.pending, c.flushed = nil, now
	c.mu.Unlock()
	ctx = context.WithoutCancel(ctx)
	err := func() error {
		if _, err := p.db.ExecContext(ctx, OriginSchema); err != nil {
			return err
		}
		tx, err := p.db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer tx.Rollback()
		for k, a := range batch {
			if _, err := tx.ExecContext(ctx, `INSERT INTO api_origin_counts(user_id,key_fp,origin,day,requests,refused,last_at,last_country)
VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(user_id,key_fp,origin,day) DO UPDATE SET requests=requests+excluded.requests,
refused=refused+excluded.refused,last_at=MAX(last_at,excluded.last_at),
last_country=CASE WHEN excluded.last_country<>'' THEN excluded.last_country ELSE last_country END`,
				k.uid, k.keyFP, k.origin, k.day, a.requests, a.refused, a.lastAt, a.country); err != nil {
				return err
			}
			p.Logf("modproxy: workspace-only: user %d %s requests=%d refused=%d country=%s", k.uid, k.origin,
				a.requests, a.refused, a.country)
		}
		return tx.Commit()
	}()
	if err != nil {
		p.Logf("modproxy: external-caller counts not saved: %v", err)
		c.mu.Lock() // put them back for the next flush
		if c.pending == nil {
			c.pending = map[originKey]*originAgg{}
		}
		for k, a := range batch {
			if b := c.pending[k]; b != nil {
				b.requests += a.requests
				b.refused += a.refused
				b.lastAt = max(b.lastAt, a.lastAt)
			} else {
				c.pending[k] = a
			}
		}
		c.mu.Unlock()
	}
	return err
}

// OriginRow is one user's non-workspace calls over a period, for the admin.
type OriginRow struct {
	UserID      int64
	Username    string
	Origin      string
	Requests    int64
	Refused     int64
	LastAt      int64
	LastCountry string
}

// ExternalCallers sums api_origin_counts since the given day, busiest
// first. A missing table is an empty result.
func ExternalCallers(ctx context.Context, db *sql.DB, since time.Time) ([]OriginRow, error) {
	rows, err := db.QueryContext(ctx, `SELECT c.user_id, COALESCE(u.username,''), c.origin, SUM(c.requests), SUM(c.refused),
MAX(c.last_at), (SELECT last_country FROM api_origin_counts x WHERE x.user_id=c.user_id AND x.origin=c.origin
 AND x.last_country<>'' ORDER BY x.last_at DESC LIMIT 1)
FROM api_origin_counts c LEFT JOIN users u ON u.id=c.user_id WHERE c.day>=?
GROUP BY c.user_id, c.origin ORDER BY SUM(c.requests) DESC, c.user_id`, since.UTC().Unix()/86400)
	if err != nil {
		if strings.Contains(err.Error(), "no such table") {
			return nil, nil
		}
		return nil, err
	}
	defer rows.Close()
	var out []OriginRow
	for rows.Next() {
		var o OriginRow
		var country sql.NullString
		if err := rows.Scan(&o.UserID, &o.Username, &o.Origin, &o.Requests, &o.Refused, &o.LastAt, &country); err != nil {
			return nil, err
		}
		o.LastCountry = country.String
		out = append(out, o)
	}
	return out, rows.Err()
}

// isIPHost reports whether a Host header names an IP address.
func isIPHost(host string) bool {
	h := host
	if hh, _, err := net.SplitHostPort(host); err == nil {
		h = hh
	}
	h = strings.Trim(h, "[]")
	_, err := netip.ParseAddr(h)
	return err == nil
}
