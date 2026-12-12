package instanceweb

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strings"
	"testing"

	"openwises/platform/internal/ops"
)

// Unit tests of the ops-pages area beyond the Python golden: the hot-update
// red line of the scheduled path, fail-closed defaults and the expiry pass.

type opsRecRunner struct {
	reqs []ops.ApplyRequest
}

func (r *opsRecRunner) Script() (string, error) { return "/pinned/apply-update.sh", nil }
func (r *opsRecRunner) Run(_ context.Context, req ops.ApplyRequest) (ops.ApplyResult, error) {
	r.reqs = append(r.reqs, req)
	return ops.ApplyResult{Stdout: "ok\n"}, nil
}

type opsFeedRT struct {
	feed, pkg []byte
	urls      []string
}

func (f *opsFeedRT) RoundTrip(r *http.Request) (*http.Response, error) {
	f.urls = append(f.urls, r.URL.String())
	body := f.feed
	if strings.HasSuffix(r.URL.Path, ".tar.gz") {
		body = f.pkg
	}
	return &http.Response{StatusCode: 200, Status: "200 OK", Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(body)), Request: r}, nil
}

func opsTestPackage(t *testing.T) ([]byte, string) {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	data := "print('new')\n"
	tw.WriteHeader(&tar.Header{Name: "platform/app/web.py", Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(data))})
	io.WriteString(tw, data)
	tw.Close()
	gz.Close()
	sum := sha256.Sum256(buf.Bytes())
	return buf.Bytes(), hex.EncodeToString(sum[:])
}

func opsTestApp(t *testing.T, world string) *App {
	t.Helper()
	g := loadGoldenFile(t, "golden_ops.json")
	a, _ := goldenApp(t, g, world)
	t.Cleanup(func() { OpsForget(a); IdeForget(a) })
	a.StaticDir = "/srv/openwises/platform/app/static"
	return a
}

func TestOpsScheduledUpdateNeverRestarts(t *testing.T) {
	a := opsTestApp(t, "base")
	pkg, sha := opsTestPackage(t)
	rt := &opsFeedRT{feed: []byte(fmt.Sprintf(`{"version": "9.0.0", "package_url": "https://openwises.com/releases/p.tar.gz", "sha256": %q}`, sha)), pkg: pkg}
	OpsSetUpdateHTTP(a, &http.Client{Transport: rt})
	runner := &opsRecRunner{}
	OpsSetApplyRunner(a, runner)
	ctx := context.Background()
	// customer settings: hot restart on (default) and full auto-apply on
	a.Store.KVSet(ctx, "update_auto_apply", "1", 1)
	res, err := OpsRunScheduledUpdate(ctx, a, "")
	if err != nil || !res.Applied || res.AppliedVersion != "9.0.0" || res.Checked != "9.0.0" {
		t.Fatalf("scheduled: %+v %v", res, err)
	}
	if res.AppliedDetail == "" {
		t.Errorf("applied detail missing: %+v", res)
	}
	if len(runner.reqs) != 1 || runner.reqs[0].Mode != "cold" {
		t.Fatalf("automatic apply must never restart: %+v", runner.reqs)
	}
	st, _, _ := a.opsUpdateState(ctx)
	last, _ := st.Value("last_applied").(*OMap)
	if pyStr(st.Value("pending_restart")) != "9.0.0" || last == nil || last.Value("restarted") != false || pyStr(last.Value("by")) != "system" {
		t.Errorf("state %v", st.Map())
	}
	row, _ := a.Store.Row(ctx, "SELECT actor, detail FROM audit_log WHERE action='update.apply'")
	if row == nil || pyStr(row["detail"]) != "pending-manual-restart" || pyStr(row["actor"]) != "system" {
		t.Errorf("audit %v", row)
	}
	// the banner announces the staged restart to the administrator
	if _, pend := a.admUpdateBanner(ctx); pyStr(pend) != "9.0.0" {
		t.Errorf("banner pending %v", pend)
	}
}

func TestOpsScheduledUpdateSettings(t *testing.T) {
	a := opsTestApp(t, "base")
	rt := &opsFeedRT{feed: []byte(`{"version": "9.0.0", "package_url": "https://x/p.tar.gz", "sha256": "00"}`)}
	OpsSetUpdateHTTP(a, &http.Client{Transport: rt})
	runner := &opsRecRunner{}
	OpsSetApplyRunner(a, runner)
	ctx := context.Background()
	res, err := OpsRunScheduledUpdate(ctx, a, "")
	if err != nil || res.Applied || res.Checked != "9.0.0" || len(runner.reqs) != 0 {
		t.Fatalf("auto_apply off must only check: %+v %v %v", res, err, runner.reqs)
	}
	a.Store.KVSet(ctx, "update_auto_check", "0", 1)
	n := len(rt.urls)
	if res, _ := OpsRunScheduledUpdate(ctx, a, ""); res.Skipped != "auto_check off" || len(rt.urls) != n {
		t.Errorf("auto_check off: %+v", res)
	}
}

func opsAdminPost(t *testing.T, a *App, path string, form url.Values) *httptest.ResponseRecorder {
	t.Helper()
	g := loadGoldenFile(t, "golden_ops.json")
	var cookie string
	for _, sc := range g.Scenarios {
		if sc.Name == "apply_none" {
			cookie = sc.Headers["cookie"]
		}
	}
	form.Set("csrf", "admcsrf")
	req := httptest.NewRequest("POST", "https://node.example.invalid"+path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Cookie", cookie)
	req.Header.Set("Origin", "https://node.example.invalid")
	req.RemoteAddr = "testclient:50000"
	rec := httptest.NewRecorder()
	a.ServeHTTP(rec, req)
	return rec
}

func TestOpsApplyFailsClosedWithoutPinnedScript(t *testing.T) {
	a := opsTestApp(t, "base")
	pkg, sha := opsTestPackage(t)
	OpsSetUpdateHTTP(a, &http.Client{Transport: &opsFeedRT{pkg: pkg}})
	ctx := context.Background()
	a.Store.KVSet(ctx, "update_state", fmt.Sprintf(`{"available": {"version": "9.0.0", "package_url": "https://x/p.tar.gz", "sha256": %q}}`, sha), 1)
	_, err := a.opsApplyUpdate(ctx, "admin", opsTriggerAdmin)
	if err == nil || err.Error() != "缺少更新脚本 scripts/apply-update.sh" {
		t.Fatalf("no runner: %v", err)
	}
	rec := opsAdminPost(t, a, "/admin/update/apply", url.Values{})
	if rec.Code != 303 || rec.Header().Get("Location") != "/admin/software" {
		t.Errorf("route: %d %v", rec.Code, rec.Header())
	}
	st, _, _ := a.opsUpdateState(ctx)
	if st.Value("available") == nil || st.Value("pending_restart") != nil {
		t.Errorf("state changed without a script: %v", st.Map())
	}
}

func TestOpsIdeAIFailsClosedWithoutGatewayNormalizer(t *testing.T) {
	a := opsTestApp(t, "base")
	rec := opsAdminPost(t, a, "/admin/settings/ide-ai", url.Values{"model": {"m1"}})
	if rec.Code != 303 {
		t.Fatalf("status %d", rec.Code)
	}
	if _, ok, _ := a.Store.KVGet(context.Background(), "ide_codex_profile"); ok {
		t.Error("profile saved without the gateway URL normalizer")
	}
}

type opsDeleteRT struct{ paths []string }

func (d *opsDeleteRT) RoundTrip(r *http.Request) (*http.Response, error) {
	d.paths = append(d.paths, r.Method+" "+r.URL.Path)
	return &http.Response{StatusCode: 204, Status: "204 No Content", Header: http.Header{}, Body: io.NopCloser(strings.NewReader("")), Request: r}, nil
}

func TestOpsDistCheckExpiry(t *testing.T) {
	a := opsTestApp(t, "ops_vendor_tok")
	ctx := context.Background()
	now := a.nowUnix()
	if _, err := a.Store.DB.Exec(`INSERT INTO distributions(id,order_id,buyer_name,delivery_mode,repo_url,deploy_key_id,gh_download_url,status,expires_at,created_at)
	 VALUES(1,'O1','a','repo','https://github.com/o/dist-o1.git',5,'','active',?,1),
	       (2,'O2','b','package','',6,'https://github.com/o/dist-o2-pkg.git#O2.zip','active',?,1),
	       (3,'O3','c','repo','https://github.com/o/dist-o3.git',7,'','active',?,1),
	       (4,'O4','d','repo','https://github.com/o/dist-o4.git',8,'','revoked',?,1)`, now, now-5, now+100, now-5); err != nil {
		t.Fatal(err)
	}
	rt := &opsDeleteRT{}
	OpsSetGitHubHTTP(a, &http.Client{Transport: rt})
	var logs []string
	n, err := OpsDistCheckExpiry(ctx, a, func(f string, v ...any) { logs = append(logs, fmt.Sprintf(f, v...)) })
	if err != nil || n != 2 {
		t.Fatalf("expired %d %v", n, err)
	}
	sort.Strings(rt.paths)
	if strings.Join(rt.paths, ",") != "DELETE /repos/o/dist-o1,DELETE /repos/o/dist-o2-pkg" {
		t.Errorf("github calls %v", rt.paths)
	}
	rows, _ := a.Store.Rows(ctx, "SELECT id, status FROM distributions ORDER BY id")
	got := ""
	for _, r := range rows {
		got += pyStr(r["status"]) + ","
	}
	if got != "expired,expired,active,revoked," {
		t.Errorf("statuses %s", got)
	}
	ev, _ := a.Store.Rows(ctx, "SELECT distribution_id, action, actor FROM distribution_events ORDER BY id")
	if len(ev) != 2 || pyStr(ev[0]["action"]) != "expired" || pyStr(ev[1]["actor"]) != "system" {
		t.Errorf("events %v", ev)
	}
	if len(logs) != 1 || logs[0] != "distribute: 2 个发放已到期失效" {
		t.Errorf("logs %v", logs)
	}
	// customer instances refuse
	c := opsTestApp(t, "base")
	if _, err := OpsDistCheckExpiry(ctx, c, nil); err == nil || err.Error() != opsVendorOnly {
		t.Errorf("customer: %v", err)
	}
}

func TestOpsPyIntForm(t *testing.T) {
	for in, want := range map[string]int64{"30": 30, " +5 ": 5, "-1": -1, "1_0": 10, "007": 7, "٣": 3} {
		if n, _, ok := opsPyIntForm(in); !ok || n != want {
			t.Errorf("%q -> %d %v", in, n, ok)
		}
	}
	for _, in := range []string{"3.5", "ten", "1__0", "_1", "1_", "", " ", "+", "²"} {
		if _, msg, ok := opsPyIntForm(in); ok || msg != "invalid literal for int() with base 10: "+pyRepr(in) {
			t.Errorf("%q accepted (%s)", in, msg)
		}
	}
}

// Q47: `openwises-instance-web -update-check` prints run_scheduled's dict
// exactly as `python -m app.admin update-check` does.
func TestOpsScheduledResultPythonJSON(t *testing.T) {
	cases := []struct {
		r    OpsScheduledResult
		want string
	}{
		{OpsScheduledResult{Skipped: "auto_check off"}, `{"skipped": "auto_check off"}`},
		{OpsScheduledResult{Error: "检查更新失败：timed out"}, `{"error": "检查更新失败：timed out"}`},
		{OpsScheduledResult{Checked: "1.0.60"}, `{"checked": "1.0.60"}`},
		{OpsScheduledResult{Checked: "9.0.0", ApplyError: "缺少更新脚本 scripts/apply-update.sh"},
			`{"checked": "9.0.0", "apply_error": "缺少更新脚本 scripts/apply-update.sh"}`},
		{OpsScheduledResult{Checked: "9.0.0", Applied: true, AppliedVersion: "9.0.0", AppliedDetail: "ok <done>\n\"q\" "},
			`{"checked": "9.0.0", "applied": {"version": "9.0.0", "restarted": false, "detail": "ok <done>\n\"q\"` + " " + `"}}`},
	}
	for _, c := range cases {
		if got := c.r.PythonJSON(); got != c.want {
			t.Errorf("PythonJSON(%+v)\n got %s\nwant %s", c.r, got, c.want)
		}
	}
}

// The scheduled apply reports the script output and is never a restart;
// without the pinned script it fails closed with Python's message.
func TestOpsScheduledUpdateAppliedDetailAndMissingScript(t *testing.T) {
	a := opsTestApp(t, "base")
	pkg, sha := opsTestPackage(t)
	rt := &opsFeedRT{feed: []byte(fmt.Sprintf(`{"version": "9.0.0", "package_url": "https://openwises.com/releases/p.tar.gz", "sha256": %q}`, sha)), pkg: pkg}
	OpsSetUpdateHTTP(a, &http.Client{Transport: rt})
	ctx := context.Background()
	a.Store.KVSet(ctx, "update_auto_apply", "1", 1)
	res, err := OpsRunScheduledUpdate(ctx, a, "")
	if err != nil || res.Applied || res.Checked != "9.0.0" || res.ApplyError == "" {
		t.Fatalf("no apply script must fail closed: %+v %v", res, err)
	}
	if got := res.PythonJSON(); !strings.HasPrefix(got, `{"checked": "9.0.0", "apply_error": `) {
		t.Errorf("json %s", got)
	}
}
