// Package pgvdrill is the Q45 (PostgreSQL) / Q46 (Valkey) acceptance
// drill for the flipped central site. It runs against the LIVE setup and
// sends every write to a throwaway target:
//
//	(a) pg_dump of the live database inside the PostgreSQL container,
//	    taken from an exported REPEATABLE READ snapshot;
//	(b) pg_restore into a new database openwises_drill_<ts>;
//	(c) row-by-row comparison of the live snapshot with the restore;
//	(d) Valkey: every key is expirable and has a TTL; a container restart
//	    (no persistence) leaves none of the pre-restart keys, and a session
//	    cookie issued before the restart is no longer accepted;
//	(e) a session-read latency sample against the customer service;
//	(f) the drill database is dropped and a PASS/FAIL table printed.
//
// Secrets are read from their files and never printed.
package pgvdrill

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	valkey "github.com/valkey-io/valkey-go"

	"openwises/platform/internal/storage/pgmigrate"
)

type check struct {
	Name   string `json:"name"`
	Result string `json:"result"` // PASS, FAIL, SKIP
	Detail string `json:"detail"`
}

// Report is the machine-readable drill outcome.
type Report struct {
	Started   string                `json:"started"`
	Finished  string                `json:"finished"`
	DrillDB   string                `json:"drill_db"`
	DumpBytes int64                 `json:"dump_bytes"`
	Snapshot  string                `json:"snapshot_id"`
	Verify    *pgmigrate.PairReport `json:"pg_verify,omitempty"`
	Valkey    map[string]any        `json:"valkey"`
	Latency   map[string]any        `json:"latency"`
	Checks    []check               `json:"checks"`
	Overall   string                `json:"overall"`
}

func (r *Report) add(name, result, detail string) {
	r.Checks = append(r.Checks, check{name, result, detail})
}

type opts struct {
	docker, pgContainer, pgDB, superPassFile string
	pgPort                                   int
	vkContainer, vkOpsPassFile, vkNamespace  string
	vkPort                                   int
	custPort                                 int
	custHost                                 string
	samples                                  int
	jsonOut                                  string
	noRestart                                bool
}

// Main runs the drill; exit 0 only when every check passed (SKIPs allowed).
func Main(argv []string, stdout, stderr io.Writer) int {
	var o opts
	fs := flag.NewFlagSet("pgvdrill", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&o.docker, "docker", "docker", "docker CLI")
	fs.StringVar(&o.pgContainer, "pg-container", "openwises-pg", "PostgreSQL container")
	fs.StringVar(&o.pgDB, "pg-db", "openwises", "live database")
	fs.IntVar(&o.pgPort, "pg-port", 5433, "PostgreSQL port on 127.0.0.1")
	fs.StringVar(&o.superPassFile, "pg-superuser-pass-file", "/etc/openwises/pg-superuser.pass", "superuser password file (root 0600)")
	fs.StringVar(&o.vkContainer, "valkey-container", "openwises-valkey", "Valkey container")
	fs.IntVar(&o.vkPort, "valkey-port", 6380, "Valkey port on 127.0.0.1")
	fs.StringVar(&o.vkOpsPassFile, "valkey-ops-pass-file", "/etc/openwises/valkey-ops.pass", "ow_ops password file (root 0600)")
	fs.StringVar(&o.vkNamespace, "valkey-namespace", "openwises", "key namespace")
	fs.IntVar(&o.custPort, "customer-port", 18092, "customer-identity port")
	fs.StringVar(&o.custHost, "customer-host", "openwises.com", "customer Host header")
	fs.IntVar(&o.samples, "samples", 200, "session reads for the latency sample")
	fs.StringVar(&o.jsonOut, "json", "", "write the JSON report here (0600)")
	fs.StringVar(&sessionCookie, "session-cookie", sessionCookie, "customer session cookie name")
	fs.BoolVar(&o.noRestart, "no-valkey-restart", false, "skip the Valkey restart part of (d)")
	if err := fs.Parse(argv); err != nil {
		return 2
	}
	rep := &Report{Started: time.Now().UTC().Format(time.RFC3339), Valkey: map[string]any{}, Latency: map[string]any{}}
	run(context.Background(), o, rep)
	rep.Finished = time.Now().UTC().Format(time.RFC3339)
	rep.Overall = "PASS"
	for _, c := range rep.Checks {
		if c.Result == "FAIL" {
			rep.Overall = "FAIL"
		}
	}
	raw, _ := json.MarshalIndent(rep, "", " ")
	if o.jsonOut != "" {
		if err := os.WriteFile(o.jsonOut, append(raw, '\n'), 0o600); err != nil {
			fmt.Fprintln(stderr, "pgvdrill: json:", err)
		}
	}
	fmt.Fprintln(stdout, string(raw))
	fmt.Fprintln(stdout, "\n=== Q45/Q46 drill summary ===")
	if rep.Verify != nil {
		fmt.Fprintf(stdout, "%-48s %10s %10s %7s %7s\n", "table", "live", "restored", "missing", "extra")
		for _, t := range rep.Verify.Tables {
			fmt.Fprintf(stdout, "%-48s %10d %10d %7d %7d\n", t.Schema+"."+t.Table, t.SourceRows, t.TargetRows, t.Missing, t.Extra)
		}
		fmt.Fprintf(stdout, "dbverify live vs %s: tables=%d unexplained=%d\n\n", rep.DrillDB, len(rep.Verify.Tables), rep.Verify.Unexplained)
	}
	for _, c := range rep.Checks {
		fmt.Fprintf(stdout, "%-5s %-34s %s\n", c.Result, c.Name, c.Detail)
	}
	fmt.Fprintf(stdout, "OVERALL %s\n", rep.Overall)
	if rep.Overall != "PASS" {
		return 1
	}
	return 0
}

func readSecret(path string) (string, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("%s must be a regular 0600 file", path)
	}
	raw, err := os.ReadFile(path)
	return strings.TrimSpace(string(raw)), err
}

func pgConfig(o opts, pass, db string) (*pgx.ConnConfig, error) {
	cfg, err := pgx.ParseConfig(fmt.Sprintf("postgres://127.0.0.1:%d/%s?sslmode=disable", o.pgPort, url.PathEscape(db)))
	if err != nil {
		return nil, err
	}
	cfg.User, cfg.Password = "postgres", pass
	cfg.ConnectTimeout = 10 * time.Second
	return cfg, nil
}

// dockerExec runs a shell snippet inside a container; the snippet reads
// the mounted secret itself, so no password ever reaches an argv.
func dockerExec(o opts, container, script string) (string, error) {
	out, err := exec.Command(o.docker, "exec", container, "sh", "-c", script).CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

var identRE = regexp.MustCompile(`^[a-z_][a-z0-9_]*$`)

func run(ctx context.Context, o opts, rep *Report) {
	pass, err := readSecret(o.superPassFile)
	if err != nil {
		rep.add("pg: superuser secret", "FAIL", err.Error())
		return
	}
	if !identRE.MatchString(o.pgDB) {
		rep.add("pg: config", "FAIL", "invalid database name")
		return
	}
	ts := time.Now().UTC().Format("20060102t150405")
	drill := "openwises_drill_" + ts
	rep.DrillDB = drill
	pgPart(ctx, o, rep, pass, drill)
	valkeyPart(ctx, o, rep)
}

func pgPart(ctx context.Context, o opts, rep *Report, pass, drill string) {
	liveCfg, err := pgConfig(o, pass, o.pgDB)
	if err != nil {
		rep.add("pg: connect live", "FAIL", err.Error())
		return
	}
	live, err := pgx.ConnectConfig(ctx, liveCfg)
	if err != nil {
		rep.add("pg: connect live", "FAIL", "connection failed")
		return
	}
	defer live.Close(context.Background())
	tx, err := live.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		rep.add("pg: snapshot", "FAIL", err.Error())
		return
	}
	defer tx.Rollback(context.Background())
	var snap string
	if err := tx.QueryRow(ctx, "SELECT pg_export_snapshot()").Scan(&snap); err != nil {
		rep.add("pg: snapshot", "FAIL", err.Error())
		return
	}
	rep.Snapshot = snap
	if !regexp.MustCompile(`^[0-9A-F-]+$`).MatchString(snap) {
		rep.add("pg: snapshot", "FAIL", "unexpected snapshot id")
		return
	}
	dump := "/tmp/" + drill + ".dump"
	pgEnv := `PGPASSWORD="$(cat /run/secrets/pgpass)" `
	start := time.Now()
	if out, err := dockerExec(o, o.pgContainer, pgEnv+"pg_dump -h 127.0.0.1 -U postgres --snapshot="+snap+" -Fc -d "+o.pgDB+" -f "+dump); err != nil {
		rep.add("(a) pg_dump live", "FAIL", firstLine(out))
		return
	}
	size, _ := dockerExec(o, o.pgContainer, "stat -c %s "+dump)
	fmt.Sscan(size, &rep.DumpBytes)
	rep.add("(a) pg_dump live", "PASS", fmt.Sprintf("%d bytes in %s from snapshot %s", rep.DumpBytes, time.Since(start).Round(time.Millisecond), snap))
	defer dockerExec(o, o.pgContainer, "rm -f "+dump)

	adminCfg, _ := pgConfig(o, pass, "postgres")
	admin, err := pgx.ConnectConfig(ctx, adminCfg)
	if err != nil {
		rep.add("(b) restore", "FAIL", "connection failed")
		return
	}
	defer admin.Close(context.Background())
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+drill+" TEMPLATE template0 ENCODING 'UTF8' LC_COLLATE 'C' LC_CTYPE 'C'"); err != nil {
		rep.add("(b) restore", "FAIL", err.Error())
		return
	}
	dropped := false
	drop := func() {
		if dropped {
			return
		}
		_, err := admin.Exec(context.Background(), "DROP DATABASE IF EXISTS "+drill+" WITH (FORCE)")
		if err != nil {
			rep.add("(f) drop drill database", "FAIL", err.Error())
			return
		}
		var n int
		admin.QueryRow(context.Background(), "SELECT count(*) FROM pg_database WHERE datname=$1", drill).Scan(&n)
		if n == 0 {
			rep.add("(f) drop drill database", "PASS", drill+" dropped")
		} else {
			rep.add("(f) drop drill database", "FAIL", drill+" still present")
		}
		dropped = true
	}
	defer drop()
	start = time.Now()
	if out, err := dockerExec(o, o.pgContainer, pgEnv+"pg_restore -h 127.0.0.1 -U postgres --exit-on-error -d "+drill+" "+dump); err != nil {
		rep.add("(b) restore", "FAIL", firstLine(out))
		return
	}
	rep.add("(b) restore", "PASS", fmt.Sprintf("into %s in %s", drill, time.Since(start).Round(time.Millisecond)))

	drillCfg, _ := pgConfig(o, pass, drill)
	dc, err := pgx.ConnectConfig(ctx, drillCfg)
	if err != nil {
		rep.add("(c) dbverify live vs drill", "FAIL", "connection failed")
		return
	}
	vr, err := pgmigrate.VerifyPGPair(ctx, tx, dc)
	dc.Close(context.Background())
	if err != nil {
		rep.add("(c) dbverify live vs drill", "FAIL", err.Error())
		return
	}
	rep.Verify = vr
	var rows int64
	for _, t := range vr.Tables {
		rows += t.SourceRows
	}
	res := "PASS"
	if vr.Unexplained > 0 || len(vr.Tables) == 0 {
		res = "FAIL"
	}
	rep.add("(c) dbverify live vs drill", res, fmt.Sprintf("schemas=%s tables=%d rows=%d unexplained=%d", strings.Join(vr.Schemas, ","), len(vr.Tables), rows, vr.Unexplained))
	drop()
}

var keyRE = regexp.MustCompile(`^ow:([a-z_][a-z0-9_]*):(customer|admin):(s|su|t|tu|a):`)

func valkeyClient(ctx context.Context, o opts, pass string) (valkey.Client, error) {
	c, err := valkey.NewClient(valkey.ClientOption{
		InitAddress: []string{fmt.Sprintf("127.0.0.1:%d", o.vkPort)}, Username: "ow_ops", Password: pass,
		DisableCache: true, ForceSingleClient: true, Dialer: net.Dialer{Timeout: 3 * time.Second},
	})
	if err != nil {
		return nil, err
	}
	pctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := c.Do(pctx, c.B().Ping().Build()).Error(); err != nil {
		c.Close()
		return nil, err
	}
	return c, nil
}

type keyScan struct {
	total, noTTL, unexpected int
	byClass                  map[string]int
	digests                  map[string]bool // sha256 of key names (names never reported)
}

func scanKeys(ctx context.Context, c valkey.Client, ns string) (*keyScan, error) {
	ks := &keyScan{byClass: map[string]int{}, digests: map[string]bool{}}
	var cursor uint64
	for {
		e, err := c.Do(ctx, c.B().Scan().Cursor(cursor).Count(1000).Build()).AsScanEntry()
		if err != nil {
			return nil, err
		}
		for _, k := range e.Elements {
			ks.total++
			sum := sha256.Sum256([]byte(k))
			ks.digests[hex.EncodeToString(sum[:])] = true
			m := keyRE.FindStringSubmatch(k)
			if m == nil || m[1] != ns {
				ks.unexpected++
				continue
			}
			ks.byClass[m[2]+":"+m[3]]++
			ttl, err := c.Do(ctx, c.B().Pttl().Key(k).Build()).AsInt64()
			if err == nil && ttl <= 0 && ttl != -2 {
				ks.noTTL++
			}
		}
		if e.Cursor == 0 {
			return ks, nil
		}
		cursor = e.Cursor
	}
}

// sessionCookie is the customer session cookie name (--session-cookie).
var sessionCookie = "__Host-openwises_session"

// probe GETs a customer page with an optional session cookie and
// returns the status and the new session cookie value ("" if none).
func probe(o opts, path, cookie string) (int, string, time.Duration, error) {
	req, _ := http.NewRequest(http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d%s", o.custPort, path), nil)
	req.Host = o.custHost
	if cookie != "" {
		req.Header.Set("Cookie", sessionCookie+"="+cookie)
	}
	client := &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return 0, "", 0, err
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	d := time.Since(start)
	for _, c := range resp.Cookies() {
		if c.Name == sessionCookie {
			return resp.StatusCode, c.Value, d, nil
		}
	}
	return resp.StatusCode, "", d, nil
}

func sessionKey(ns, cookie string) string {
	sum := sha256.Sum256([]byte(cookie))
	return "ow:" + ns + ":customer:s:" + hex.EncodeToString(sum[:])
}

func valkeyPart(ctx context.Context, o opts, rep *Report) {
	pass, err := readSecret(o.vkOpsPassFile)
	if err != nil {
		rep.add("valkey: ops secret", "FAIL", err.Error())
		return
	}
	c, err := valkeyClient(ctx, o, pass)
	if err != nil {
		rep.add("valkey: connect", "FAIL", "connection failed")
		return
	}
	defer func() { c.Close() }()
	if v, err := c.Do(ctx, c.B().ConfigGet().Parameter("save").Build()).AsStrMap(); err == nil {
		rep.Valkey["save"] = v["save"]
	}
	if v, err := c.Do(ctx, c.B().ConfigGet().Parameter("appendonly").Build()).AsStrMap(); err == nil {
		rep.Valkey["appendonly"] = v["appendonly"]
	}
	persistOff := rep.Valkey["save"] == "" && rep.Valkey["appendonly"] == "no"
	ks, err := scanKeys(ctx, c, o.vkNamespace)
	if err != nil {
		rep.add("(d) valkey keys expirable", "FAIL", err.Error())
		return
	}
	rep.Valkey["keys_before"] = ks.total
	rep.Valkey["classes_before"] = ks.byClass
	res := "PASS"
	if ks.unexpected > 0 || ks.noTTL > 0 || !persistOff {
		res = "FAIL"
	}
	rep.add("(d) valkey keys expirable", res, fmt.Sprintf("keys=%d unexpected=%d without_ttl=%d persistence_off=%v", ks.total, ks.unexpected, ks.noTTL, persistOff))

	// drill session: an anonymous session the drill creates itself
	status, cookie, _, err := probe(o, "/account/login", "")
	if err != nil || cookie == "" {
		rep.add("(d) drill session issued", "FAIL", fmt.Sprintf("status=%d err=%v", status, err))
		return
	}
	exists, _ := c.Do(ctx, c.B().Exists().Key(sessionKey(o.vkNamespace, cookie)).Build()).AsInt64()
	st2, again, _, _ := probe(o, "/account/login", cookie)
	res = "PASS"
	if exists != 1 || again != "" || st2 != 200 {
		res = "FAIL"
	}
	rep.add("(d) drill session issued", res, fmt.Sprintf("anonymous session in Valkey=%v, reused without rotation=%v", exists == 1, again == ""))
	rep.add("(d) authenticated cookie test", "SKIP", "needs a login; creating a test account would write to the live accounts table, so the drill uses its own anonymous session instead")

	// (e) latency: session reads (resolve + touch) with the drill cookie
	var lat []time.Duration
	codes := map[int]int{}
	t0 := time.Now()
	for i := 0; i < o.samples; i++ {
		st, rot, d, err := probe(o, "/account/login", cookie)
		if err != nil {
			codes[0]++
			continue
		}
		codes[st]++
		if rot == "" {
			lat = append(lat, d)
		}
	}
	wall := time.Since(t0)
	sort.Slice(lat, func(i, j int) bool { return lat[i] < lat[j] })
	pct := func(p float64) float64 {
		if len(lat) == 0 {
			return 0
		}
		i := int(p*float64(len(lat))) - 1
		if i < 0 {
			i = 0
		}
		return float64(lat[i].Microseconds()) / 1000
	}
	rep.Latency = map[string]any{"path": "/account/login (session read+touch)", "samples": o.samples, "ok": len(lat),
		"p50_ms": pct(0.50), "p95_ms": pct(0.95), "max_ms": pct(1.0), "req_per_s": float64(o.samples) / wall.Seconds(), "status_counts": codes}
	res = "PASS"
	if len(lat) < o.samples*99/100 {
		res = "FAIL"
	}
	rep.add("(e) session-read latency", res, fmt.Sprintf("n=%d p50=%.2fms p95=%.2fms %.0f req/s", len(lat), pct(0.5), pct(0.95), float64(o.samples)/wall.Seconds()))

	if o.noRestart {
		rep.add("(d) valkey restart drops sessions", "SKIP", "--no-valkey-restart")
		return
	}
	// restart: no persistence, so nothing that existed before survives
	before := ks.digests
	before[hexKey(sessionKey(o.vkNamespace, cookie))] = true
	c.Close()
	if out, err := exec.Command(o.docker, "restart", o.vkContainer).CombinedOutput(); err != nil {
		rep.add("(d) valkey restart drops sessions", "FAIL", firstLine(string(out)))
		return
	}
	var c2 valkey.Client
	for i := 0; i < 30; i++ {
		if c2, err = valkeyClient(ctx, o, pass); err == nil {
			break
		}
		time.Sleep(time.Second)
	}
	if c2 == nil {
		rep.add("(d) valkey restart drops sessions", "FAIL", "Valkey did not come back")
		return
	}
	c = c2
	after, err := scanKeys(ctx, c, o.vkNamespace)
	if err != nil {
		rep.add("(d) valkey restart drops sessions", "FAIL", err.Error())
		return
	}
	survived := 0
	for d := range after.digests {
		if before[d] {
			survived++
		}
	}
	rep.Valkey["keys_right_after_restart"] = after.total
	rep.Valkey["pre_restart_keys_surviving"] = survived
	res = "PASS"
	if survived != 0 {
		res = "FAIL"
	}
	rep.add("(d) valkey restart drops sessions", res, fmt.Sprintf("pre-restart keys surviving=%d (keys right after restart=%d, created by new traffic)", survived, after.total))

	// the old cookie is no longer a session
	var st3 int
	var rotated string
	for i := 0; i < 20; i++ { // services reconnect to Valkey
		st3, rotated, _, err = probe(o, "/account/login", cookie)
		if err == nil && st3 == 200 {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	stAcct, _, _, _ := probe(o, "/account", cookie)
	res = "PASS"
	if st3 != 200 || rotated == "" || rotated == cookie {
		res = "FAIL"
	}
	rep.add("(d) old cookie rejected", res, fmt.Sprintf("GET /account/login -> %d with a NEW session cookie=%v; GET /account -> %d", st3, rotated != "" && rotated != cookie, stAcct))
	rep.Valkey["old_cookie_account_status"] = stAcct
}

func hexKey(k string) string {
	sum := sha256.Sum256([]byte(k))
	return hex.EncodeToString(sum[:])
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}
