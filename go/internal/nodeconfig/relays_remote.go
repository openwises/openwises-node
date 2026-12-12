package nodeconfig

// relays_remote.go — the centre calling its relays (-15s): the admin API
// of each relay (GET /admin/stats, POST /admin/drain; go/internal/relay
// admin.go on the relay side), authorised by a short admin ticket signed
// with the same Ed25519 key as the leg tickets, and Globalping latency
// measurements of the relay's /healthz.
//
// RelayPollPass is the background read-only poll (customer worker, every
// RelayPollInterval): one GET /admin/stats per relay that is not disabled,
// the answer cached in relay_status (heartbeat = last good answer) and a
// row in relay_samples for the charts; old samples and latency rows are
// pruned. It changes nothing on any relay or node.
//
// Relay addresses are infrastructure: only public addresses are called
// (no loopback, private or link-local targets), never a user's address.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"openwises/platform/internal/publicprobe"
)

// RelayPollInterval is the worker's stats poll interval.
const RelayPollInterval = 5 * time.Minute

// relayAdminTicketTTL stays well under the relay's 120 s bound.
const relayAdminTicketTTL = 60

// relayCallTimeout keeps an on-demand call inside one channel request.
const relayCallTimeout = 4 * time.Second

// RelaySignAdmin is the relay admin ticket (relay.SignAdmin format:
// base64url(JSON {relay, scope, exp}) "." base64url(signature)). A minimal
// copy so the centre does not depend on the relay package's admin API.
func RelaySignAdmin(priv ed25519.PrivateKey, relayID, scope string, exp int64) string {
	body, _ := json.Marshal(struct {
		Relay string `json:"relay"`
		Scope string `json:"scope"`
		Exp   int64  `json:"exp"`
	}{relayID, scope, exp})
	b := base64.RawURLEncoding
	return b.EncodeToString(body) + "." + b.EncodeToString(ed25519.Sign(priv, body))
}

// relayPublicAddr refuses loopback, private, link-local and unspecified
// targets (the relay must be a public server).
func relayPublicAddr(ip net.IP) bool {
	return ip != nil && ip.IsGlobalUnicast() && !ip.IsPrivate() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast()
}

// relayDialContext dials only public addresses.
func relayDialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	ips, err := net.DefaultResolver.LookupIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	var d net.Dialer
	for _, ip := range ips {
		if relayPublicAddr(ip) {
			return d.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		}
	}
	return nil, errors.New("relay address is not public")
}

func (s *Service) relayHTTP() *http.Client {
	if s.RelayHTTP != nil {
		return s.RelayHTTP
	}
	return &http.Client{Timeout: relayCallTimeout, Transport: &http.Transport{DialContext: relayDialContext, TLSHandshakeTimeout: relayCallTimeout, ResponseHeaderTimeout: relayCallTimeout},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// relayCall makes one admin call (scope stats|drain).
func (s *Service) relayCall(ctx context.Context, r RelayInfo, method, path, scope string, body any) (map[string]any, error) {
	priv, err := s.RelayKey()
	if err != nil {
		return nil, err
	}
	host, port := relayHostPort(r.URL)
	if host == "" {
		return nil, ErrRelayRequest
	}
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, "https://"+net.JoinHostPort(host, port)+path, rd)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "OW-Relay "+RelaySignAdmin(priv, r.ID, scope, time.Now().Unix()+relayAdminTicketTTL))
	req.Header.Set("User-Agent", "openwises-centre/relays")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := s.relayHTTP().Do(req)
	if err != nil {
		return nil, errors.New("unreachable")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, errors.New("status " + strconv.Itoa(resp.StatusCode))
	}
	var out map[string]any
	if err := json.NewDecoder(io.LimitReader(resp.Body, relayStatsMaxBody)).Decode(&out); err != nil || out == nil {
		return nil, errors.New("bad answer")
	}
	return out, nil
}

// relayTrimStats keeps the documented keys, bounded lists and short texts.
func relayTrimStats(x map[string]any) map[string]any {
	out := map[string]any{}
	for _, k := range []string{"relay", "version", "started_at", "uptime_s", "draining", "sessions", "bytes", "proc", "tls"} {
		if v, ok := x[k]; ok {
			if s, isStr := v.(string); isStr && len(s) > 120 {
				v = s[:120]
			}
			out[k] = v
		}
	}
	if n, ok := x["nodes"].([]any); ok {
		if len(n) > 500 {
			n = n[:500]
		}
		out["nodes"] = n
	}
	if e, ok := x["events"].([]any); ok {
		if len(e) > 100 {
			e = e[len(e)-100:]
		}
		for i, v := range e {
			if m, ok := v.(map[string]any); ok {
				d := anyStr(m["detail"])
				if len(d) > 200 {
					d = d[:200]
				}
				e[i] = map[string]any{"at": anyInt(m["at"]), "kind": relayShort(anyStr(m["kind"]), 40), "detail": d}
			}
		}
		out["events"] = e
	}
	return out
}

func relayShort(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// pollRelay fetches and records one relay's stats; it returns the stats.
func (s *Service) pollRelay(ctx context.Context, r RelayInfo) (map[string]any, error) {
	now := s.now()
	st, err := s.relayCall(ctx, r, http.MethodGet, "/admin/stats", "stats", nil)
	if err != nil {
		_, _ = s.DB.Exec(`INSERT INTO relay_status(relay_id,ok_at,tried_at,error,stats) VALUES(?,0,?,?,'')
ON CONFLICT(relay_id) DO UPDATE SET tried_at=excluded.tried_at,error=excluded.error`, r.ID, now, relayShort(err.Error(), 120))
		return nil, err
	}
	st = relayTrimStats(st)
	raw, _ := json.Marshal(st)
	_, _ = s.DB.Exec(`INSERT INTO relay_status(relay_id,ok_at,tried_at,error,stats) VALUES(?,?,?,'',?)
ON CONFLICT(relay_id) DO UPDATE SET ok_at=excluded.ok_at,tried_at=excluded.tried_at,error='',stats=excluded.stats`, r.ID, now, now, string(raw))
	sess, _ := st["sessions"].(map[string]any)
	by, _ := st["bytes"].(map[string]any)
	proc, _ := st["proc"].(map[string]any)
	idle := int64(0)
	nodes, _ := st["nodes"].([]any)
	for _, n := range nodes {
		m, _ := n.(map[string]any)
		idle += anyInt(m["idle_legs"])
	}
	cpu, _ := proc["cpu_seconds"].(float64)
	_, _ = s.DB.Exec(`INSERT INTO relay_samples(relay_id,at,active,today,idle,bytes_in,bytes_out,cpu_ms,rss,uptime) VALUES(?,?,?,?,?,?,?,?,?,?) ON CONFLICT(relay_id,at) DO NOTHING`,
		r.ID, now, anyInt(sess["active"]), anyInt(sess["today"]), idle, anyInt(by["in"]), anyInt(by["out"]), int64(cpu*1000), anyInt(proc["rss_bytes"]), anyInt(st["uptime_s"]))
	return st, nil
}

// RelayPollPass is one background poll of every relay that is not
// disabled (read-only; see the file comment). It returns the number of
// relays that answered.
func (s *Service) RelayPollPass(ctx context.Context) (int, error) {
	list, err := s.RelayList()
	if err != nil {
		if missingTable(err) {
			return 0, nil
		}
		return 0, err
	}
	now := s.now()
	_, _ = s.DB.Exec(`DELETE FROM relay_samples WHERE at<?`, now-RelaySampleKeep)
	_, _ = s.DB.Exec(`DELETE FROM relay_latency WHERE at<?`, now-RelayLatencyKeep)
	_, _ = s.DB.Exec(`DELETE FROM relay_codes WHERE expires<?`, now-7*86400)
	ok := 0
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 4)
	for _, r := range list {
		if r.State != relayStateActive {
			continue
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(r RelayInfo) {
			defer wg.Done()
			defer func() { <-sem }()
			c, cancel := context.WithTimeout(ctx, 8*time.Second)
			defer cancel()
			if _, err := s.pollRelay(c, r); err == nil {
				mu.Lock()
				ok++
				mu.Unlock()
			}
		}(r)
	}
	wg.Wait()
	return ok, nil
}

// --- probes ---

var relayProbeMu sync.Mutex
var relayProbing = map[string]int64{}

// relayProbeMinGap throttles on-demand measurements per relay.
const relayProbeMinGap = 10 * 60

// relayProbe runs the Globalping groups against the relay's /healthz in
// the background and stores one latency row per group.
func (s *Service) relayProbe(r RelayInfo) bool {
	now := s.now()
	relayProbeMu.Lock()
	if at, busy := relayProbing[r.ID]; busy && now-at < relayProbeMinGap {
		relayProbeMu.Unlock()
		return false
	}
	relayProbing[r.ID] = now
	relayProbeMu.Unlock()
	host, port := relayHostPort(r.URL)
	p, _ := strconv.Atoi(port)
	measure := s.RelayMeasure
	if measure == nil {
		c := &publicprobe.Client{HTTP: &http.Client{Timeout: 30 * time.Second}}
		measure = c.Measure
	}
	go func() {
		for _, g := range publicprobe.DefaultGroups {
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			st, err := measure(ctx, publicprobe.Target{Kind: "relay", ID: r.ID, Host: host, Path: "/healthz", Port: p}, g)
			cancel()
			if err != nil {
				continue
			}
			_, _ = s.DB.Exec(`INSERT INTO relay_latency(relay_id,grp,at,p50,p95,n,fail) VALUES(?,?,?,?,?,?,?) ON CONFLICT(relay_id,grp,at) DO NOTHING`,
				r.ID, g.Name, s.now(), st.HTTPp50, st.HTTPp95, st.N, st.Fail)
		}
	}()
	return true
}

// relayRemoteOp runs stats / drain / job / probe / delete.
func (s *Service) relayRemoteOp(op string, p map[string]any, actor string, now int64) (map[string]any, bool, error) {
	id, ok := relayIDOf(p)
	if !ok {
		return nil, true, ErrRelayRequest
	}
	r, found, err := s.relayByID(id)
	if err != nil || !found {
		return nil, true, errOr(err, ErrRelayRequest)
	}
	ctx, cancel := context.WithTimeout(context.Background(), relayCallTimeout)
	defer cancel()
	switch op {
	case "stats":
		if !relayFields(p, []string{"id"}) {
			return nil, true, ErrRelayRequest
		}
		_, err := s.pollRelay(ctx, r)
		out := map[string]any{"relay": s.relayFull(r, s.now(), false)}
		if err != nil {
			out["error"] = err.Error()
		}
		return out, true, nil
	case "drain":
		on, isBool := p["on"].(bool)
		if !isBool || !relayFields(p, []string{"id", "on"}) {
			return nil, true, ErrRelayRequest
		}
		res, err := s.relayCall(ctx, r, http.MethodPost, "/admin/drain", "drain", map[string]any{"on": on})
		s.auditRelay(actor, "drain:"+id+":"+strconv.FormatBool(on)+":"+map[bool]string{true: "ok", false: "failed"}[err == nil])
		if err != nil {
			return nil, true, ErrRelayBusy
		}
		_, _ = s.pollRelay(ctx, r)
		return map[string]any{"draining": res["draining"] == true, "active": anyInt(res["active"])}, true, nil
	case "probe":
		if !relayFields(p, []string{"id"}) {
			return nil, true, ErrRelayRequest
		}
		started := s.relayProbe(r)
		if started {
			s.auditRelay(actor, "probe:"+id)
		}
		return map[string]any{"started": started}, true, nil
	case "job":
		kind, _ := p["kind"].(string)
		if !relayFields(p, []string{"id", "kind"}) {
			return nil, true, ErrRelayRequest
		}
		jid, err := s.startRelayJob(r, kind, actor)
		if err != nil {
			return nil, true, err
		}
		return map[string]any{"job": jid}, true, nil
	case "delete":
		if !relayFields(p, []string{"id"}) {
			return nil, true, ErrRelayRequest
		}
		st, perr := s.pollRelay(ctx, r)
		allowed := false
		if perr == nil {
			sess, _ := st["sessions"].(map[string]any)
			allowed = st["draining"] == true && anyInt(sess["active"]) == 0
		} else {
			last := s.relayStatus(id)
			allowed = last.OKAt == 0 || now-last.OKAt > relayOfflineDel
		}
		if !allowed {
			return nil, true, ErrRelayBusy
		}
		err := s.tx(func(tx *sql.Tx) error {
			for _, q := range []string{`DELETE FROM relays WHERE id=?`, `DELETE FROM relay_meta WHERE id=?`, `DELETE FROM relay_codes WHERE relay_id=?`,
				`DELETE FROM relay_status WHERE relay_id=?`, `DELETE FROM relay_samples WHERE relay_id=?`, `DELETE FROM relay_latency WHERE relay_id=?`,
				`DELETE FROM relay_jobs WHERE relay_id=?`, `DELETE FROM relay_overrides WHERE relay_id=?`} {
				if _, err := tx.Exec(q, id); err != nil {
					return err
				}
			}
			return relayAudit(tx, actor, "delete:"+id, now)
		})
		if err != nil {
			return nil, true, err
		}
		return map[string]any{"deleted": true}, true, nil
	}
	return nil, true, ErrRelayRequest
}

// relayErrText is a short, secret-free error line.
func relayErrText(err error) string {
	if err == nil {
		return ""
	}
	return relayShort(strings.TrimSpace(err.Error()), 160)
}
