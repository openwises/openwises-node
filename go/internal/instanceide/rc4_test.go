//go:build linux

package instanceide

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"openwises/platform/internal/gateway"
	"openwises/platform/internal/ide"
	"openwises/platform/internal/instanceweb"
)

func rc4App(t *testing.T) *instanceweb.App {
	t.Helper()
	dir := t.TempDir()
	data, cfgDir := filepath.Join(dir, "data"), filepath.Join(dir, "cfg")
	os.MkdirAll(data, 0o700)
	os.MkdirAll(cfgDir, 0o700)
	db, err := sql.Open("sqlite", "file:"+filepath.Join(data, "platform.db"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE kv_store(key TEXT PRIMARY KEY, value BLOB, updated_at INTEGER);`); err != nil {
		t.Fatal(err)
	}
	db.Close()
	env := map[string]string{"PLATFORM_DATA_DIR": data, "PLATFORM_CONFIG_DIR": cfgDir, "PLATFORM_IDE_ENABLED": "1",
		"PLATFORM_BASE_URL": "https://node.example.invalid", "PLATFORM_GATEWAY_URL": "https://gw.example.invalid"}
	s, err := instanceweb.LoadSettings(func(k string) string { return env[k] }, dir)
	if err != nil {
		t.Fatal(err)
	}
	a, err := instanceweb.New(instanceweb.Options{Settings: s})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		instanceweb.IdeSetCodexModels(a, nil)
		instanceweb.UsrSetAdminIDEReset(a, nil)
		instanceweb.IdeForget(a)
		instanceweb.UsrForget(a)
		a.Store.Close()
	})
	return a
}

func writeArtifact(t *testing.T, name, body string) (string, string) {
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256([]byte(body))
	return p, hex.EncodeToString(h[:])
}

// No RC4 option: nothing changes (RC3 seams stay in place).
func TestWireRC4AllOff(t *testing.T) {
	a := rc4App(t)
	Wire(a, ConfigFor(a))
	before := fmt.Sprintf("%T", instanceweb.IdeCodexRuntimeOf(a))
	if err := WireRC4(a, ConfigFor(a), RC4Options{}); err != nil {
		t.Fatal(err)
	}
	if after := fmt.Sprintf("%T", instanceweb.IdeCodexRuntimeOf(a)); after != before {
		t.Fatalf("codex runtime %s -> %s with all RC4 options off", before, after)
	}
}

func TestPinnedFile(t *testing.T) {
	p, sum := writeArtifact(t, "bin", "payload")
	if f, err := pinnedFile(p, sum); err != nil {
		t.Fatal(err)
	} else {
		f.Close()
	}
	for _, c := range [][2]string{{"", sum}, {"rel/bin", sum}, {p, ""}, {p, strings.Repeat("0", 64)}, {p + ".missing", sum}} {
		if f, err := pinnedFile(c[0], c[1]); err == nil {
			f.Close()
			t.Fatalf("pinnedFile(%q, %q) accepted", c[0], c[1])
		}
	}
}

// Model authority needs this service's own gateway client.
func TestWireRC4ModelAuthorityNeedsGateway(t *testing.T) {
	a := rc4App(t)
	if err := WireRC4(a, ConfigFor(a), RC4Options{ModelAuthority: true}); err == nil {
		t.Fatal("model authority wired without a gateway client")
	}
	if err := WireRC4(a, ConfigFor(a), RC4Options{ModelAuthority: true, Gateway: &gateway.Client{}}); err == nil {
		t.Fatal("model authority wired with an empty gateway command")
	}
	if err := WireRC4(a, ConfigFor(a), RC4Options{ModelAuthority: true, Gateway: &gateway.Client{Cmd: []string{"/bin/false"}}}); err != nil {
		t.Fatalf("model authority with a gateway client: %v", err)
	}
}

// Codex job: every artifact pinned; a missing or mismatched one refuses to
// start (never a partial setup), and the gateway binary is a path+sha256,
// never a command.
func TestWireRC4CodexJobRefusesUnpinnedArtifacts(t *testing.T) {
	a := rc4App(t)
	gw, gwSum := writeArtifact(t, "gw", "gw")
	ln, lnSum := writeArtifact(t, "launcher", "{}")
	wk, wkSum := writeArtifact(t, "worker", "w")
	st, stSum := writeArtifact(t, "startup", "s")
	full := RC4Options{CodexJob: true, CodexGatewayBin: gw, CodexGatewaySHA: gwSum, LauncherPath: ln, LauncherSHA: lnSum,
		ExtWorkerPath: wk, ExtWorkerSHA: wkSum, ExtStartupPath: st, ExtStartupSHA: stSum, CodeServerSHA: strings.Repeat("a", 64)}
	before := fmt.Sprintf("%T", instanceweb.IdeCodexRuntimeOf(a))
	muts := map[string]func(*RC4Options){
		"no gateway bin":        func(o *RC4Options) { o.CodexGatewayBin = "" },
		"gateway as command":    func(o *RC4Options) { o.CodexGatewayBin = "gateway-cli --json" },
		"gateway sha mismatch":  func(o *RC4Options) { o.CodexGatewaySHA = lnSum },
		"no launcher":           func(o *RC4Options) { o.LauncherPath = "" },
		"launcher sha mismatch": func(o *RC4Options) { o.LauncherSHA = gwSum },
		"no worker sha":         func(o *RC4Options) { o.ExtWorkerSHA = "" },
		"startup missing":       func(o *RC4Options) { o.ExtStartupPath = st + ".gone" },
		"no code-server sha":    func(o *RC4Options) { o.CodeServerSHA = "" },
		"launcher not artifact": func(o *RC4Options) {}, // "{}" is not a valid LauncherArtifact
	}
	for name, m := range muts {
		o := full
		m(&o)
		if err := WireRC4(a, ConfigFor(a), o); err == nil {
			t.Fatalf("%s: wired", name)
		}
		if after := fmt.Sprintf("%T", instanceweb.IdeCodexRuntimeOf(a)); after != before {
			t.Fatalf("%s: runtime replaced on a refused wiring", name)
		}
	}
}

type fakeConfigurer struct {
	err    error
	got    []string
	closed *int
}

func (f *fakeConfigurer) ConfigureExisting(_ context.Context, id int64, name string) error {
	f.got = append(f.got, fmt.Sprint(id, ":", name))
	return f.err
}
func (f *fakeConfigurer) Close() error { *f.closed++; return nil }

type prevRuntime struct{ published []string }

func (p *prevRuntime) PrepareGateway(context.Context, instanceweb.IdeCodexGatewayRequest) (string, error) {
	return "", errors.New("prev must not be used for prepare")
}
func (p *prevRuntime) PublishSnapshot(_ context.Context, uid int64, username string, st instanceweb.IdeCodexState) error {
	p.published = append(p.published, fmt.Sprint(uid, username, st.Code))
	return nil
}

func TestCodexJobRuntime(t *testing.T) {
	ctx := context.Background()
	closed := 0
	ok := &fakeConfigurer{closed: &closed}
	prev := &prevRuntime{}
	rt := codexJobRuntime{prev: prev, compose: func(_ context.Context, uid int64) (interface {
		ConfigureExisting(context.Context, int64, string) error
		Close() error
	}, error) {
		if uid != 10 {
			return nil, errors.New("wrong uid")
		}
		return ok, nil
	}}
	code, err := rt.PrepareGateway(ctx, instanceweb.IdeCodexGatewayRequest{SysUser: "u_hank", OwnerID: 10})
	if err != nil || code != "configured" || len(ok.got) != 1 || ok.got[0] != "10:hank" || closed != 1 {
		t.Fatalf("configured: %q %v %v closed=%d", code, err, ok.got, closed)
	}
	if code, _ := rt.PrepareGateway(ctx, instanceweb.IdeCodexGatewayRequest{SysUser: "u_x", OwnerID: 11}); code != "connection_failed" {
		t.Fatalf("compose refusal: %q", code)
	}
	ok.err = errors.New("job refused")
	if code, _ := rt.PrepareGateway(ctx, instanceweb.IdeCodexGatewayRequest{SysUser: "u_hank", OwnerID: 10}); code != "connection_failed" || closed != 2 {
		t.Fatalf("configure refusal: %q closed=%d", code, closed)
	}
	if err := rt.PublishSnapshot(ctx, 10, "hank", instanceweb.IdeCodexState{Code: "configured"}); err != nil || len(prev.published) != 1 {
		t.Fatalf("publish: %v %v", err, prev.published)
	}
}

// Reset job: a missing/unpinned job refuses to start and leaves the RC3
// reset path in place.
func TestWireRC4ResetJobRefusesUnpinned(t *testing.T) {
	a := rc4App(t)
	job, sum := writeArtifact(t, "job", "not the reset job")
	for name, o := range map[string]RC4Options{
		"no path":      {ResetJob: true, ResetJobSHA: sum, ResetConfigPath: "/nonexistent/config.json"},
		"not the job":  {ResetJob: true, ResetJobPath: job, ResetJobSHA: sum, ResetConfigPath: "/nonexistent/config.json"},
		"sha mismatch": {ResetJob: true, ResetJobPath: job, ResetJobSHA: strings.Repeat("0", 64)},
	} {
		if err := WireRC4(a, ConfigFor(a), o); err == nil {
			t.Fatalf("%s: wired", name)
		}
	}
}

func TestResetErr(t *testing.T) {
	if e := resetErr(fmt.Errorf("x: %w", ide.ErrAdminResetAuthorization)); e == nil || e.Error() != "请重新登录管理员账号。" {
		t.Fatalf("authorization: %v", e)
	}
	if e := resetErr(ide.ErrConfiguration); e == nil || e.Error() != MapError(ide.ErrConfiguration).Error() {
		t.Fatalf("configuration: %v", e)
	}
}
