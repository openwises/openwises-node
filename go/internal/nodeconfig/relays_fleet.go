package nodeconfig

// relays_fleet.go — the relay (中继) fleet behind /admin/relays (-15s):
// per-relay details (name, notes, address owner fields), SSH credentials
// (sealed with the customer plane's settings cipher, never returned),
// one-time enrolment codes, per-node overrides, the cached status of the
// last stats poll, samples for charts and measured latency.
//
// Operations (configuration channel, relays.<name>; every change audited
// in auth_audit as relay.<name>:<id>[:<detail>]):
//
//	relays.detail   {"id","range":"24h|7d"}              -> {"relay":{…},"series":[…],"latency":[…],"jobs":[…]}
//	relays.create   {"id","url","region","name",…}       -> {"relay":{…}}   (state active, test_only: 仅测试)
//	relays.edit     {"id","name","region","notes",…}     -> {"relay":{…}}
//	relays.state    {"id","to":"enable|disable|test_only"}
//	relays.secret   {"id","kind":"password|key","value","port","user"} | {"id","clear":true}
//	relays.code     {"id"}                               -> {"code","expires","command"} (shown once)
//	relays.stats    {"id"}                               -> fresh poll, {"relay":{…}}
//	relays.drain    {"id","on":bool}                     -> {"draining","active"}
//	relays.job      {"id","kind":"test|install|upgrade|restart"} -> {"job":"<id>"} (SSH, runs in background)
//	relays.probe    {"id"}                               -> {"started":bool} (Globalping, background)
//	relays.delete   {"id"}                               -> {"deleted":true} (drained and 0 sessions, or offline 24 h)
//	relays.override {"instance_id","mode":"auto|force|never","relay"}
//	relays.find     {"q"}                                -> {"ids":[…]} (node number, city, host name or id)
//	relays.impact   {}                                   -> {"nodes":n,"sessions":n} (what 「为所有节点开启」 changes)

import (
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

// RelayFleetSchema is the additive DDL of the fleet tables (with Schema).
var RelayFleetSchema = []string{
	`CREATE TABLE IF NOT EXISTS relay_meta(id TEXT PRIMARY KEY,name TEXT NOT NULL DEFAULT '',notes TEXT NOT NULL DEFAULT '',ip TEXT NOT NULL DEFAULT '',
    country TEXT NOT NULL DEFAULT '',city TEXT NOT NULL DEFAULT '',isp TEXT NOT NULL DEFAULT '',asn TEXT NOT NULL DEFAULT '',provider TEXT NOT NULL DEFAULT '',
    ip_type TEXT NOT NULL DEFAULT '',ip_version TEXT NOT NULL DEFAULT '',tls_mode TEXT NOT NULL DEFAULT '',ssh_port INTEGER NOT NULL DEFAULT 22,
    ssh_user TEXT NOT NULL DEFAULT '',ssh_kind TEXT NOT NULL DEFAULT '',ssh_secret TEXT NOT NULL DEFAULT '',ssh_hostkey TEXT NOT NULL DEFAULT '',updated INTEGER NOT NULL)`,
	`CREATE TABLE IF NOT EXISTS relay_codes(hash TEXT PRIMARY KEY,relay_id TEXT NOT NULL,created INTEGER NOT NULL,expires INTEGER NOT NULL,used_at INTEGER NOT NULL DEFAULT 0,actor TEXT NOT NULL)`,
	`CREATE TABLE IF NOT EXISTS relay_overrides(instance_id TEXT PRIMARY KEY,mode TEXT NOT NULL,relay_id TEXT NOT NULL DEFAULT '',actor TEXT NOT NULL,updated INTEGER NOT NULL)`,
	`CREATE TABLE IF NOT EXISTS relay_status(relay_id TEXT PRIMARY KEY,ok_at INTEGER NOT NULL DEFAULT 0,tried_at INTEGER NOT NULL DEFAULT 0,error TEXT NOT NULL DEFAULT '',stats TEXT NOT NULL DEFAULT '')`,
	`CREATE TABLE IF NOT EXISTS relay_samples(relay_id TEXT NOT NULL,at INTEGER NOT NULL,active INTEGER NOT NULL,today INTEGER NOT NULL,idle INTEGER NOT NULL,
    bytes_in INTEGER NOT NULL,bytes_out INTEGER NOT NULL,cpu_ms INTEGER NOT NULL,rss INTEGER NOT NULL,uptime INTEGER NOT NULL,PRIMARY KEY(relay_id,at))`,
	`CREATE TABLE IF NOT EXISTS relay_latency(relay_id TEXT NOT NULL,grp TEXT NOT NULL,at INTEGER NOT NULL,p50 INTEGER NOT NULL,p95 INTEGER NOT NULL,n INTEGER NOT NULL,fail INTEGER NOT NULL,PRIMARY KEY(relay_id,grp,at))`,
	`CREATE TABLE IF NOT EXISTS relay_jobs(id TEXT PRIMARY KEY,relay_id TEXT NOT NULL,kind TEXT NOT NULL,state TEXT NOT NULL,steps TEXT NOT NULL DEFAULT '',started INTEGER NOT NULL,finished INTEGER NOT NULL DEFAULT 0,actor TEXT NOT NULL)`,
}

// Fleet limits.
const (
	RelayCodeTTL      = 30 * 60    // one-time enrolment code lifetime (s)
	RelayOnlineWindow = 10 * 60    // a relay without a stats answer for this long is offline
	RelaySampleKeep   = 31 * 86400 // samples kept (traffic over 30 days)
	RelayLatencyKeep  = 8 * 86400  // latency history kept
	relayOfflineDel   = 24 * 3600  // an offline relay may be deleted after this
	relayJobStale     = 15 * 60    // a running job older than this was interrupted
	relayTextMax      = 120        // name / provider / isp …
	relayNotesMax     = 1000       // notes
	relaySecretMax    = 16 * 1024  // password or private key
	relayFindMax      = 20         // node search results
	relayModeAuto     = "auto"     // override modes
	relayModeForce    = "force"
	relayModeNever    = "never"
	relayCodePrefix   = "owr"      // enrolment code prefix
	relayStatsMaxBody = 256 * 1024 // stats answer cap
	relayAnswerNodes  = 100        // nodes in one detail answer
	relayAnswerEvents = 50         // events in one detail answer
	relayDefaultPort  = "443"
	relayTLSAuto      = "auto"
	relayTLSFiles     = "files"
	relayDefaultUser  = "root"
	relayAuditPrefix  = "relay."
	relayIPv4         = "ipv4"
	relayIPv6         = "ipv6"
	relayIPDual       = "dual"
	relayIPDC         = "datacenter"
	relayIPRes        = "residential"
)

// RelaySecretBox seals SSH credentials (the portal settings cipher).
type RelaySecretBox interface {
	CipherEncrypt(plaintext []byte) (string, error)
	CipherDecrypt(sealed string) ([]byte, error)
}

// ErrRelayBusy refuses an action the relay's state does not allow.
var ErrRelayBusy = errors.New("Relay not ready for this action")

var (
	relayASNRe  = regexp.MustCompile(`^(AS)?[0-9]{1,10}$`)
	relayUserRe = regexp.MustCompile(`^[a-z_][a-z0-9_.-]{0,31}$`)
	relayCodeRe = regexp.MustCompile(`^owr[0-9a-f]{32}$`)
)

// RelayMeta is the admin-entered part of a relay.
type RelayMeta struct {
	Name, Notes, IP, Country, City, ISP, ASN, Provider, IPType, IPVersion, TLSMode string
	SSHPort                                                                        int64
	SSHUser, SSHKind, SSHHostKey                                                   string
	HasSecret                                                                      bool
}

func (s *Service) relayMeta(id string) (RelayMeta, error) {
	var m RelayMeta
	var secret string
	err := s.DB.QueryRow(`SELECT name,notes,ip,country,city,isp,asn,provider,ip_type,ip_version,tls_mode,ssh_port,ssh_user,ssh_kind,ssh_secret,ssh_hostkey FROM relay_meta WHERE id=?`, id).
		Scan(&m.Name, &m.Notes, &m.IP, &m.Country, &m.City, &m.ISP, &m.ASN, &m.Provider, &m.IPType, &m.IPVersion, &m.TLSMode, &m.SSHPort, &m.SSHUser, &m.SSHKind, &secret, &m.SSHHostKey)
	if errors.Is(err, sql.ErrNoRows) {
		return RelayMeta{SSHPort: 22}, nil
	}
	m.HasSecret = secret != ""
	return m, err
}

func (s *Service) relayByID(id string) (RelayInfo, bool, error) {
	var r RelayInfo
	var t int64
	err := s.DB.QueryRow(`SELECT id,url,region,state,test_only,created,updated FROM relays WHERE id=?`, id).Scan(&r.ID, &r.URL, &r.Region, &r.State, &t, &r.Created, &r.Updated)
	if errors.Is(err, sql.ErrNoRows) {
		return r, false, nil
	}
	r.TestOnly = t != 0
	return r, err == nil, err
}

// relayHostPort splits a relay URL into host and port ("443" by default).
func relayHostPort(u string) (string, string) {
	p, err := url.Parse(u)
	if err != nil {
		return "", ""
	}
	port := p.Port()
	if port == "" {
		port = relayDefaultPort
	}
	return p.Hostname(), port
}

// relayStatus is the cached poll result.
type relayStatus struct {
	OKAt, TriedAt int64
	Err           string
	Stats         map[string]any
}

func (s *Service) relayStatus(id string) relayStatus {
	var st relayStatus
	var raw string
	if s.DB.QueryRow(`SELECT ok_at,tried_at,error,stats FROM relay_status WHERE relay_id=?`, id).Scan(&st.OKAt, &st.TriedAt, &st.Err, &raw) == nil && raw != "" {
		_ = json.Unmarshal([]byte(raw), &st.Stats)
	}
	return st
}

// relayRunState is 运行 running / 排空 draining / 停用 disabled / 离线 offline / 未部署 new.
func relayRunState(r RelayInfo, st relayStatus, now int64) string {
	switch {
	case r.State != relayStateActive:
		return "disabled"
	case st.OKAt == 0:
		return "new"
	case now-st.OKAt > RelayOnlineWindow:
		return "offline"
	case st.Stats["draining"] == true:
		return "draining"
	}
	return "running"
}

// relayFull is the wire view of one relay (no secret, ever).
func (s *Service) relayFull(r RelayInfo, now int64, detail bool) map[string]any {
	m, _ := s.relayMeta(r.ID)
	st := s.relayStatus(r.ID)
	host, port := relayHostPort(r.URL)
	out := relayWire(r)
	out["host"], out["port"] = host, port
	out["name"], out["notes"], out["ip"], out["country"], out["city"] = m.Name, m.Notes, m.IP, m.Country, m.City
	out["isp"], out["asn"], out["provider"], out["ip_type"], out["ip_version"], out["tls_mode"] = m.ISP, m.ASN, m.Provider, m.IPType, m.IPVersion, m.TLSMode
	out["ssh"] = map[string]any{"port": m.SSHPort, "user": m.SSHUser, "kind": m.SSHKind, "set": m.HasSecret, "hostkey": m.SSHHostKey}
	out["run"] = relayRunState(r, st, now)
	out["ok_at"], out["tried_at"], out["error"] = st.OKAt, st.TriedAt, st.Err
	sum := map[string]any{}
	if x := st.Stats; x != nil {
		for _, k := range []string{"version", "started_at", "uptime_s", "draining"} {
			sum[k] = x[k]
		}
		sum["sessions"], sum["bytes"], sum["proc"], sum["tls"] = x["sessions"], x["bytes"], x["proc"], x["tls"]
		idle, using := int64(0), []any{}
		nodes, _ := x["nodes"].([]any)
		for _, n := range nodes {
			nm, _ := n.(map[string]any)
			idle += anyInt(nm["idle_legs"])
			if len(using) < relayAnswerNodes {
				using = append(using, map[string]any{"node": anyStr(nm["node"]), "idle_legs": anyInt(nm["idle_legs"]), "active_sessions": anyInt(nm["active_sessions"])})
			}
		}
		sum["idle_legs"] = idle
		sum["nodes"] = len(nodes)
		if detail {
			sum["using"] = using
			ev, _ := x["events"].([]any)
			if len(ev) > relayAnswerEvents {
				ev = ev[len(ev)-relayAnswerEvents:]
			}
			sum["events"] = ev
		}
	}
	out["stats"] = sum
	day, month := s.relayTraffic(r.ID, now)
	out["traffic_today"], out["traffic_30d"] = day, month
	out["latency"] = s.relayLatestLatency(r.ID)
	return out
}

// relayTraffic sums the traffic (in+out bytes) since UTC midnight and over
// 30 days from the samples: positive deltas of the relay's counters, a
// counter reset (restart) counts the new value.
func (s *Service) relayTraffic(id string, now int64) (int64, int64) {
	rows, err := s.DB.Query(`SELECT at,bytes_in,bytes_out FROM relay_samples WHERE relay_id=? AND at>=? ORDER BY at`, id, now-30*86400)
	if err != nil {
		return 0, 0
	}
	defer rows.Close()
	midnight := now - now%86400
	var day, month, prev int64
	first := true
	for rows.Next() {
		var at, in, out int64
		if rows.Scan(&at, &in, &out) != nil {
			continue
		}
		v := in + out
		d := v - prev
		if d < 0 {
			d = v
		}
		if first {
			d, first = 0, false
		}
		prev = v
		month += d
		if at >= midnight {
			day += d
		}
	}
	return day, month
}

func (s *Service) relayLatestLatency(id string) []any {
	rows, err := s.DB.Query(`SELECT grp,at,p50,p95,n,fail FROM relay_latency l WHERE relay_id=? AND at=(SELECT MAX(at) FROM relay_latency x WHERE x.relay_id=l.relay_id AND x.grp=l.grp) ORDER BY grp`, id)
	if err != nil {
		return []any{}
	}
	defer rows.Close()
	out := []any{}
	for rows.Next() {
		var g string
		var at, p50, p95, n, fail int64
		if rows.Scan(&g, &at, &p50, &p95, &n, &fail) == nil {
			out = append(out, map[string]any{"group": g, "at": at, "p50": p50, "p95": p95, "n": n, "fail": fail})
		}
	}
	return out
}

// relaySeries is the chart data: [at, active, idle, bytes] buckets (5 min
// for 24 h, 1 h for 7 d) and the latency history.
func (s *Service) relaySeries(id, rng string, now int64) ([]any, []any) {
	span, step := int64(86400), int64(300)
	if rng == "7d" {
		span, step = 7*86400, 3600
	}
	rows, err := s.DB.Query(`SELECT at,active,idle,bytes_in,bytes_out FROM relay_samples WHERE relay_id=? AND at>=? ORDER BY at`, id, now-span-step)
	series := []any{}
	if err == nil {
		type b struct{ at, active, idle, bytes int64 }
		var cur *b
		var prev int64
		first := true
		flush := func() {
			if cur != nil {
				series = append(series, []any{cur.at, cur.active, cur.idle, cur.bytes})
			}
		}
		for rows.Next() {
			var at, act, idle, in, out int64
			if rows.Scan(&at, &act, &idle, &in, &out) != nil {
				continue
			}
			v := in + out
			d := v - prev
			if d < 0 {
				d = v
			}
			if first {
				d, first = 0, false
			}
			prev = v
			if at < now-span {
				continue
			}
			k := at - at%step
			if cur == nil || cur.at != k {
				flush()
				cur = &b{at: k}
			}
			cur.active = max(cur.active, act)
			cur.idle = max(cur.idle, idle)
			cur.bytes += d
		}
		flush()
		rows.Close()
	}
	lat := []any{}
	if rows, err := s.DB.Query(`SELECT grp,at,p50 FROM relay_latency WHERE relay_id=? AND at>=? ORDER BY at LIMIT 400`, id, now-span); err == nil {
		for rows.Next() {
			var g string
			var at, p50 int64
			if rows.Scan(&g, &at, &p50) == nil {
				lat = append(lat, []any{g, at, p50})
			}
		}
		rows.Close()
	}
	return series, lat
}

func (s *Service) relayJobs(id string, limit int) []any {
	out := []any{}
	rows, err := s.DB.Query(`SELECT id,kind,state,steps,started,finished,actor FROM relay_jobs WHERE relay_id=? ORDER BY started DESC LIMIT ?`, id, limit)
	if err != nil {
		return out
	}
	defer rows.Close()
	now := s.now()
	for rows.Next() {
		var jid, kind, state, steps, actor string
		var started, finished int64
		if rows.Scan(&jid, &kind, &state, &steps, &started, &finished, &actor) != nil {
			continue
		}
		if state == "running" && now-started > relayJobStale {
			state = "interrupted"
		}
		var st []any
		_ = json.Unmarshal([]byte(steps), &st)
		if st == nil {
			st = []any{}
		}
		out = append(out, map[string]any{"id": jid, "kind": kind, "state": state, "steps": st, "started": started, "finished": finished, "actor": actor})
	}
	return out
}

// --- payload helpers ---

func relayFields(p map[string]any, required []string, optional ...string) bool {
	ok := map[string]bool{}
	for _, k := range required {
		if _, has := p[k]; !has {
			return false
		}
		ok[k] = true
	}
	for _, k := range optional {
		ok[k] = true
	}
	for k := range p {
		if !ok[k] {
			return false
		}
	}
	return true
}

// relayText accepts trimmed printable text of at most n runes.
func relayText(v any, n int) (string, bool) {
	if v == nil {
		return "", true
	}
	s, ok := v.(string)
	if !ok {
		return "", false
	}
	s = strings.TrimSpace(s)
	if !utf8.ValidString(s) || utf8.RuneCountInString(s) > n {
		return "", false
	}
	for _, r := range s {
		if r < 0x20 && r != '\n' && r != '\t' || r == 0x7f {
			return "", false
		}
	}
	return s, true
}

var relayMetaKeys = []string{"name", "notes", "ip", "country", "city", "isp", "asn", "provider", "ip_type", "ip_version", "tls_mode"}

// parseRelayMeta reads the admin-entered fields (all optional).
func parseRelayMeta(p map[string]any) (map[string]string, error) {
	out := map[string]string{}
	for _, k := range relayMetaKeys {
		v, has := p[k]
		if !has {
			continue
		}
		n := relayTextMax
		if k == "notes" {
			n = relayNotesMax
		}
		s, ok := relayText(v, n)
		if !ok || k != "notes" && strings.ContainsAny(s, "\n\t") {
			return nil, ErrRelayRequest
		}
		switch k {
		case "ip":
			if s != "" && net.ParseIP(s) == nil {
				return nil, ErrRelayRequest
			}
		case "country":
			s = strings.ToUpper(s)
			if s != "" && !relayRegionRe.MatchString(s) {
				return nil, ErrRelayRequest
			}
		case "asn":
			s = strings.ToUpper(s)
			if s != "" && !relayASNRe.MatchString(s) {
				return nil, ErrRelayRequest
			}
			if s != "" && !strings.HasPrefix(s, "AS") {
				s = "AS" + s
			}
		case "ip_type":
			if s != "" && s != relayIPDC && s != relayIPRes {
				return nil, ErrRelayRequest
			}
		case "ip_version":
			if s != "" && s != relayIPv4 && s != relayIPv6 && s != relayIPDual {
				return nil, ErrRelayRequest
			}
		case "tls_mode":
			if s != "" && s != relayTLSAuto && s != relayTLSFiles {
				return nil, ErrRelayRequest
			}
		}
		out[k] = s
	}
	return out, nil
}

func (s *Service) saveRelayMeta(tx *sql.Tx, id string, f map[string]string, now int64) error {
	if _, err := tx.Exec(`INSERT INTO relay_meta(id,updated) VALUES(?,?) ON CONFLICT(id) DO NOTHING`, id, now); err != nil {
		return err
	}
	keys := make([]string, 0, len(f))
	for k := range f {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		// k is one of relayMetaKeys (fixed column names).
		if _, err := tx.Exec(`UPDATE relay_meta SET `+k+`=?,updated=? WHERE id=?`, f[k], now, id); err != nil {
			return err
		}
	}
	return nil
}

func relayAudit(tx *sql.Tx, actor, action string, now int64) error {
	_, err := tx.Exec(`INSERT INTO auth_audit(actor,action,at) VALUES(?,?,?)`, actor, relayAuditPrefix+action, now)
	return err
}

func (s *Service) auditRelay(actor, action string) {
	_, _ = s.DB.Exec(`INSERT INTO auth_audit(actor,action,at) VALUES(?,?,?)`, actor, relayAuditPrefix+action, s.now())
}

func relayIDOf(p map[string]any) (string, bool) {
	id, _ := p["id"].(string)
	return id, relayIDRe.MatchString(id)
}

// fleetOp runs the -15s operations; handled=false for unknown names.
func (s *Service) fleetOp(op string, p map[string]any, actor string) (map[string]any, bool, error) {
	now := s.now()
	switch op {
	case "detail":
		id, ok := relayIDOf(p)
		rng, _ := p["range"].(string)
		if !ok || !relayFields(p, []string{"id"}, "range") || rng != "" && rng != "24h" && rng != "7d" {
			return nil, true, ErrRelayRequest
		}
		r, found, err := s.relayByID(id)
		if err != nil || !found {
			return nil, true, errOr(err, ErrRelayRequest)
		}
		series, lat := s.relaySeries(id, rng, now)
		return map[string]any{"relay": s.relayFull(r, now, true), "series": series, "latency": lat, "jobs": s.relayJobs(id, 5), "now": now}, true, nil
	case "create":
		return s.relayCreate(p, actor, now)
	case "edit":
		id, ok := relayIDOf(p)
		if !ok || !relayFields(p, []string{"id"}, append([]string{"region"}, relayMetaKeys...)...) {
			return nil, true, ErrRelayRequest
		}
		r, found, err := s.relayByID(id)
		if err != nil || !found {
			return nil, true, errOr(err, ErrRelayRequest)
		}
		f, err := parseRelayMeta(p)
		if err != nil {
			return nil, true, err
		}
		region, _ := p["region"].(string)
		if _, has := p["region"]; has && !relayRegionRe.MatchString(region) {
			return nil, true, ErrRelayRequest
		}
		err = s.tx(func(tx *sql.Tx) error {
			if region != "" && region != r.Region {
				if _, err := tx.Exec(`UPDATE relays SET region=?,updated=? WHERE id=?`, region, now, id); err != nil {
					return err
				}
			}
			if err := s.saveRelayMeta(tx, id, f, now); err != nil {
				return err
			}
			return relayAudit(tx, actor, "edit:"+id, now)
		})
		if err != nil {
			return nil, true, err
		}
		r, _, _ = s.relayByID(id)
		return map[string]any{"relay": s.relayFull(r, now, false)}, true, nil
	case "state":
		id, ok := relayIDOf(p)
		to, _ := p["to"].(string)
		if !ok || !relayFields(p, []string{"id", "to"}) {
			return nil, true, ErrRelayRequest
		}
		state, test := relayStateActive, 0
		switch to {
		case "enable":
			// Going live needs a relay that answers (test connection or
			// deploy first): a stats answer within RelayOnlineWindow.
			if st := s.relayStatus(id); st.OKAt == 0 || now-st.OKAt > RelayOnlineWindow {
				return nil, true, ErrRelayBusy
			}
		case "disable":
			state = relayStateOff
		case "test_only":
			test = 1
		default:
			return nil, true, ErrRelayRequest
		}
		var n int64
		err := s.tx(func(tx *sql.Tx) error {
			res, err := tx.Exec(`UPDATE relays SET state=?,test_only=?,updated=? WHERE id=?`, state, test, now, id)
			if err != nil {
				return err
			}
			n, _ = res.RowsAffected()
			if n == 0 {
				return ErrRelayRequest
			}
			return relayAudit(tx, actor, "state:"+id+":"+to, now)
		})
		if err != nil {
			return nil, true, err
		}
		r, _, _ := s.relayByID(id)
		return map[string]any{"relay": s.relayFull(r, now, false)}, true, nil
	case "secret":
		return s.relaySecretOp(p, actor, now)
	case "code":
		id, ok := relayIDOf(p)
		if !ok || !relayFields(p, []string{"id"}) {
			return nil, true, ErrRelayRequest
		}
		if _, found, err := s.relayByID(id); err != nil || !found {
			return nil, true, errOr(err, ErrRelayRequest)
		}
		code, err := s.newRelayCode(id, actor, now)
		if err != nil {
			return nil, true, err
		}
		return map[string]any{"code": code, "expires": now + RelayCodeTTL, "command": s.relayInstallCommand(id, code)}, true, nil
	case "override":
		return s.relayOverrideOp(p, actor, now)
	case "find":
		q, ok := relayText(p["q"], 64)
		if !ok || !relayFields(p, []string{"q"}) || q == "" {
			return nil, true, ErrRelayRequest
		}
		return map[string]any{"ids": s.relayFindNodes(q)}, true, nil
	case "impact":
		if len(p) != 0 {
			return nil, true, ErrRelayRequest
		}
		n, sess := s.relayImpact()
		return map[string]any{"nodes": n, "sessions": sess}, true, nil
	case "stats", "drain", "job", "probe", "delete":
		return s.relayRemoteOp(op, p, actor, now)
	}
	return nil, false, nil
}

func errOr(err, alt error) error {
	if err != nil {
		return err
	}
	return alt
}

func (s *Service) relayCreate(p map[string]any, actor string, now int64) (map[string]any, bool, error) {
	if !relayFields(p, []string{"id", "url", "region"}, append([]string{"ssh_port", "ssh_user"}, relayMetaKeys...)...) {
		return nil, true, ErrRelayRequest
	}
	id, ok := relayIDOf(p)
	raw, _ := p["url"].(string)
	region, _ := p["region"].(string)
	u, uok := ValidRelayURL(raw)
	if !ok || !uok || !relayRegionRe.MatchString(region) {
		return nil, true, ErrRelayRequest
	}
	f, err := parseRelayMeta(p)
	if err != nil {
		return nil, true, err
	}
	port, user := int64(22), relayDefaultUser
	if v, has := p["ssh_port"]; has {
		port = anyInt(v)
		if port < 1 || port > 65535 {
			return nil, true, ErrRelayRequest
		}
	}
	if v, has := p["ssh_user"]; has {
		user, _ = v.(string)
		if !relayUserRe.MatchString(user) {
			return nil, true, ErrRelayRequest
		}
	}
	if f["tls_mode"] == "" {
		f["tls_mode"] = relayTLSFiles
		if _, port := relayHostPort(u); port == relayDefaultPort {
			f["tls_mode"] = relayTLSAuto
		}
	}
	err = s.tx(func(tx *sql.Tx) error {
		var n int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM relays WHERE id=? OR url=?`, id, u).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			return ErrRelayBusy
		}
		if _, err := tx.Exec(`INSERT INTO relays(id,url,region,state,test_only,created,updated) VALUES(?,?,?,?,1,?,?)`, id, u, region, relayStateActive, now, now); err != nil {
			return err
		}
		if err := s.saveRelayMeta(tx, id, f, now); err != nil {
			return err
		}
		if _, err := tx.Exec(`UPDATE relay_meta SET ssh_port=?,ssh_user=? WHERE id=?`, port, user, id); err != nil {
			return err
		}
		return relayAudit(tx, actor, "create:"+id, now)
	})
	if err != nil {
		return nil, true, err
	}
	r, _, _ := s.relayByID(id)
	return map[string]any{"relay": s.relayFull(r, now, false)}, true, nil
}

// relaySecretOp stores (sealed) or clears a relay's SSH login. The value
// never leaves this function except sealed into relay_meta.ssh_secret.
func (s *Service) relaySecretOp(p map[string]any, actor string, now int64) (map[string]any, bool, error) {
	id, ok := relayIDOf(p)
	if !ok {
		return nil, true, ErrRelayRequest
	}
	if _, found, err := s.relayByID(id); err != nil || !found {
		return nil, true, errOr(err, ErrRelayRequest)
	}
	if p["clear"] == true {
		if !relayFields(p, []string{"id", "clear"}) {
			return nil, true, ErrRelayRequest
		}
		err := s.tx(func(tx *sql.Tx) error {
			if _, err := tx.Exec(`INSERT INTO relay_meta(id,updated) VALUES(?,?) ON CONFLICT(id) DO NOTHING`, id, now); err != nil {
				return err
			}
			if _, err := tx.Exec(`UPDATE relay_meta SET ssh_kind='',ssh_secret='',updated=? WHERE id=?`, now, id); err != nil {
				return err
			}
			return relayAudit(tx, actor, "secret_clear:"+id, now)
		})
		return map[string]any{"cleared": err == nil}, true, err
	}
	if !relayFields(p, []string{"id", "kind", "value"}, "port", "user") {
		return nil, true, ErrRelayRequest
	}
	kind, _ := p["kind"].(string)
	value, _ := p["value"].(string)
	if kind != "password" && kind != "key" || value == "" || len(value) > relaySecretMax || !utf8.ValidString(value) {
		return nil, true, ErrRelayRequest
	}
	if kind == "key" {
		if _, err := parseRelaySigner(value); err != nil {
			return nil, true, ErrRelayRequest
		}
	}
	port, user := int64(-1), ""
	if v, has := p["port"]; has {
		port = anyInt(v)
		if port < 1 || port > 65535 {
			return nil, true, ErrRelayRequest
		}
	}
	if v, has := p["user"]; has {
		user, _ = v.(string)
		if !relayUserRe.MatchString(user) {
			return nil, true, ErrRelayRequest
		}
	}
	if s.RelaySecrets == nil {
		return nil, true, ErrRelayBusy
	}
	sealed, err := s.RelaySecrets.CipherEncrypt([]byte(value))
	if err != nil {
		return nil, true, err
	}
	err = s.tx(func(tx *sql.Tx) error {
		if _, err := tx.Exec(`INSERT INTO relay_meta(id,updated) VALUES(?,?) ON CONFLICT(id) DO NOTHING`, id, now); err != nil {
			return err
		}
		if _, err := tx.Exec(`UPDATE relay_meta SET ssh_kind=?,ssh_secret=?,updated=? WHERE id=?`, kind, sealed, now, id); err != nil {
			return err
		}
		if port > 0 {
			if _, err := tx.Exec(`UPDATE relay_meta SET ssh_port=? WHERE id=?`, port, id); err != nil {
				return err
			}
		}
		if user != "" {
			if _, err := tx.Exec(`UPDATE relay_meta SET ssh_user=? WHERE id=?`, user, id); err != nil {
				return err
			}
		}
		return relayAudit(tx, actor, "secret_set:"+id+":"+kind, now)
	})
	return map[string]any{"saved": err == nil}, true, err
}

// --- enrolment codes ---

func relayCodeHash(code string) string {
	h := sha256.Sum256([]byte(code))
	return hex.EncodeToString(h[:])
}

func (s *Service) newRelayCode(id, actor string, now int64) (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	code := relayCodePrefix + hex.EncodeToString(b)
	err := s.tx(func(tx *sql.Tx) error {
		// Older unused codes of this relay stop working.
		if _, err := tx.Exec(`DELETE FROM relay_codes WHERE relay_id=? AND used_at=0`, id); err != nil {
			return err
		}
		if _, err := tx.Exec(`DELETE FROM relay_codes WHERE expires<?`, now-7*86400); err != nil {
			return err
		}
		if _, err := tx.Exec(`INSERT INTO relay_codes(hash,relay_id,created,expires,used_at,actor) VALUES(?,?,?,?,0,?)`, relayCodeHash(code), id, now, now+RelayCodeTTL, actor); err != nil {
			return err
		}
		return relayAudit(tx, actor, "code:"+id, now)
	})
	return code, err
}

// claimRelayCode marks the code used (once, before it expires) and
// returns its relay id.
func (s *Service) claimRelayCode(code string, now int64) (string, error) {
	if !relayCodeRe.MatchString(code) {
		return "", ErrRelayRequest
	}
	var id string
	err := s.tx(func(tx *sql.Tx) error {
		h := relayCodeHash(code)
		if err := tx.QueryRow(`SELECT relay_id FROM relay_codes WHERE hash=? AND used_at=0 AND expires>?`, h, now).Scan(&id); err != nil {
			return ErrRelayRequest
		}
		res, err := tx.Exec(`UPDATE relay_codes SET used_at=? WHERE hash=? AND used_at=0`, now, h)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return ErrRelayRequest
		}
		return relayAudit(tx, "relay:"+id, "enrol:"+id, now)
	})
	return id, err
}

// relayInstallCommand is the one-line install for a relay server.
func (s *Service) relayInstallCommand(id, code string) string {
	r, _, _ := s.relayByID(id)
	m, _ := s.relayMeta(id)
	host, _ := relayHostPort(r.URL)
	tls := m.TLSMode
	if tls == "" {
		tls = relayTLSFiles
	}
	origin := strings.TrimRight(s.Origin, "/")
	return "curl -fsSL " + origin + RelayInstallPath + " | sudo sh -s -- --code " + code + " --centre " + origin + " --host " + host + " --tls " + tls
}

// --- overrides and node search ---

func (s *Service) relayOverrideOp(p map[string]any, actor string, now int64) (map[string]any, bool, error) {
	inst, _ := p["instance_id"].(string)
	mode, _ := p["mode"].(string)
	rid, _ := p["relay"].(string)
	if !relayFields(p, []string{"instance_id", "mode"}, "relay") || !relayNodeRe.MatchString(inst) || inst == relayScopeGlobal {
		return nil, true, ErrRelayRequest
	}
	switch mode {
	case relayModeAuto, relayModeNever:
		if rid != "" {
			return nil, true, ErrRelayRequest
		}
	case relayModeForce:
		if _, found, err := s.relayByID(rid); err != nil || !relayIDRe.MatchString(rid) || !found {
			return nil, true, errOr(err, ErrRelayRequest)
		}
	default:
		return nil, true, ErrRelayRequest
	}
	err := s.tx(func(tx *sql.Tx) error {
		if mode == relayModeAuto {
			if _, err := tx.Exec(`DELETE FROM relay_overrides WHERE instance_id=?`, inst); err != nil {
				return err
			}
		} else if _, err := tx.Exec(`INSERT INTO relay_overrides(instance_id,mode,relay_id,actor,updated) VALUES(?,?,?,?,?)
ON CONFLICT(instance_id) DO UPDATE SET mode=excluded.mode,relay_id=excluded.relay_id,actor=excluded.actor,updated=excluded.updated`, inst, mode, rid, actor, now); err != nil {
			return err
		}
		detail := mode
		if rid != "" {
			detail += ":" + rid
		}
		return relayAudit(tx, actor, "override:"+inst+":"+detail, now)
	})
	if err != nil {
		return nil, true, err
	}
	return map[string]any{"overrides": s.relayOverrides()}, true, nil
}

// relayOverrides lists every override ({instance_id, mode, relay}).
func (s *Service) relayOverrides() []any {
	out := []any{}
	rows, err := s.DB.Query(`SELECT instance_id,mode,relay_id FROM relay_overrides ORDER BY instance_id LIMIT 500`)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var i, m, r string
		if rows.Scan(&i, &m, &r) == nil {
			out = append(out, map[string]any{"instance_id": i, "mode": m, "relay": r})
		}
	}
	return out
}

// relayOverride is the node's override ("" = auto).
func relayOverride(q relayQ, instanceID string) (mode, relayID string, err error) {
	rows, err := q([]string{"mode", "relay_id"}, `SELECT mode,relay_id FROM relay_overrides WHERE instance_id=?`, instanceID)
	if err != nil {
		if missingTable(err) {
			return "", "", nil
		}
		return "", "", err
	}
	for _, r := range rows {
		return anyStr(r[0]), anyStr(r[1]), nil
	}
	return "", "", nil
}

// relayFindNodes finds nodes by number (「#12」 or 12), place, host name
// or instance id; at most relayFindMax ids.
func (s *Service) relayFindNodes(q string) []any {
	out := []any{}
	seen := map[string]bool{}
	add := func(rows *sql.Rows, err error) {
		if err != nil {
			return
		}
		defer rows.Close()
		for rows.Next() && len(out) < relayFindMax {
			var id string
			if rows.Scan(&id) == nil && !seen[id] {
				seen[id] = true
				out = append(out, id)
			}
		}
	}
	num := strings.TrimPrefix(strings.TrimSpace(q), "#")
	if n, err := strconv.ParseInt(num, 10, 64); err == nil && n > 0 {
		add(s.DB.Query(`SELECT instance_id FROM node_numbers WHERE node_no=?`, n))
	}
	if relayNodeRe.MatchString(q) {
		add(s.DB.Query(`SELECT instance_id FROM node_caps WHERE instance_id=?`, q))
	}
	like := "%" + strings.NewReplacer("%", "", "_", "").Replace(strings.ToLower(q)) + "%"
	if like != "%%" {
		add(s.DB.Query(`SELECT d.instance_id FROM instance_connector_delivery d LEFT JOIN partner_sites p ON p.domain=d.hostname
 WHERE LOWER(COALESCE(d.hostname,'')) LIKE ? OR LOWER(COALESCE(p.city,'')) LIKE ? OR LOWER(COALESCE(p.city_en,'')) LIKE ? OR LOWER(COALESCE(p.country,''))=? ORDER BY d.instance_id LIMIT 20`,
			like, like, like, strings.ToLower(q)))
	}
	return out
}

// relayImpact counts the nodes that report relay_legs and are not opted
// out or set to never, and their active paid sessions (seats): what
// default_all switches on.
func (s *Service) relayImpact() (int64, int64) {
	rows, err := s.DB.Query(`SELECT instance_id,caps FROM node_caps`)
	if err != nil {
		return 0, 0
	}
	var ids []string
	for rows.Next() {
		var id, caps string
		if rows.Scan(&id, &caps) == nil && hasCap(strings.Split(caps, ","), CapRelayLegs) {
			ids = append(ids, id)
		}
	}
	rows.Close()
	var nodes, seats int64
	for _, id := range ids {
		var out int
		_ = s.DB.QueryRow(`SELECT COUNT(*) FROM relay_settings WHERE scope=? AND name=? AND value<>0`, id, relayOptOut).Scan(&out)
		var never int
		_ = s.DB.QueryRow(`SELECT COUNT(*) FROM relay_overrides WHERE instance_id=? AND mode=?`, id, relayModeNever).Scan(&never)
		if out > 0 || never > 0 {
			continue
		}
		nodes++
		var n int64
		if s.DB.QueryRow(`SELECT COUNT(*) FROM seat_subscriptions WHERE instance_id=? AND revoked_at=0 AND status IN ('active','trialing','past_due')`, id).Scan(&n) == nil {
			seats += n
		}
	}
	return nodes, seats
}
