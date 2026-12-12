//go:build linux

package instanceide

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"openwises/platform/internal/ide"
	"openwises/platform/internal/idecodexsetup"
	"openwises/platform/internal/instanceweb"
)

// The Go port's Codex message table equals Root's idecodexsetup table.
func TestCodexMessagesMatchRoot(t *testing.T) {
	codes := append(idecodexsetup.MessageCodes(), "bogus")
	for _, code := range codes {
		for _, lang := range []string{"zh", "en", "fr"} {
			want := idecodexsetup.State{Code: code}.Public(lang)
			got := instanceweb.IdeCodexState{Code: code}.Public(lang)
			if got.Str("code") != want.Code || got.Str("label") != want.Label || got.Str("message") != want.Message {
				t.Errorf("%s/%s: got %v want %+v", code, lang, got.Map(), want)
			}
		}
	}
}

func TestGatewayBaseURL(t *testing.T) {
	if got, err := GatewayBaseURL("https://gw.example.invalid"); err != nil || got != "https://gw.example.invalid/v1" {
		t.Fatalf("%q %v", got, err)
	}
	if _, err := GatewayBaseURL("http://gw.example.invalid"); err == nil {
		t.Fatal("http gateway accepted")
	}
}

func TestMapError(t *testing.T) {
	for in, want := range map[error]string{
		ide.ErrDisabled:               "服务器当前未开放网页 IDE",
		ide.ErrNotProvisioned:         "工作台尚未开通，请联系管理员检查开通状态",
		ide.ErrPasswordLength:         "新密码至少 8 位",
		ide.ErrPasswordRestartPending: "IDE 密码已保存，但工作台启动失败，请联系管理员恢复服务；无需提供你的密码。",
	} {
		var ie *instanceweb.I18nError
		if err := MapError(in); !errors.As(err, &ie) || ie.Kind != "IdeError" || err.Error() != want {
			t.Errorf("%v -> %v", in, err)
		}
	}
	other := errors.New("db down")
	if MapError(other) != other {
		t.Error("unexpected error was wrapped")
	}
}

// Wire on a real App: the password setter reaches Root's OwnPasswordSetter
// and maps its errors; App.Codex switches to the connection_status port.
func TestWire(t *testing.T) {
	dir := t.TempDir()
	data, cfgDir := filepath.Join(dir, "data"), filepath.Join(dir, "cfg")
	os.MkdirAll(data, 0o700)
	os.MkdirAll(cfgDir, 0o700)
	db, err := sql.Open("sqlite", "file:"+filepath.Join(data, "platform.db"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE plans(id INTEGER PRIMARY KEY, ssh_access INTEGER, models TEXT, concurrency INTEGER);
INSERT INTO plans VALUES(1,1,'',NULL);
CREATE TABLE users(id INTEGER PRIMARY KEY, username TEXT, status TEXT, expires_at INTEGER, ssh_access INTEGER, plan_id INTEGER, ugroup TEXT, concurrency INTEGER, password_hash TEXT);
CREATE TABLE gateway_keys(user_id INTEGER PRIMARY KEY, key_id TEXT, secret_enc BLOB);
CREATE TABLE ide_access(user_id INTEGER PRIMARY KEY, port INTEGER, pw_hash TEXT, secret_enc BLOB, temp INTEGER, updated_at INTEGER);
CREATE TABLE kv_store(key TEXT PRIMARY KEY, value BLOB, updated_at INTEGER);
CREATE TABLE audit_log(id INTEGER PRIMARY KEY, actor TEXT, action TEXT, target TEXT, detail TEXT, created_at INTEGER);
INSERT INTO users VALUES(1,'hank','active',4102444800,1,1,'all',NULL,'');`); err != nil {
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
	defer a.Store.Close()
	defer instanceweb.IdeForget(a)
	cfg := ConfigFor(a)
	if cfg.Bind != "0.0.0.0" || !cfg.IDEEnabled {
		t.Fatalf("config %+v", cfg)
	}
	Wire(a, cfg)
	if pub := a.Codex.Public(context.Background(), 1, nil, false, "en"); pub["code"] != "not_configured" {
		t.Fatalf("codex state %v", pub) // no ide_codex_profile kv
	}
	// No gateway key: Root's eligibility answers with the ide.py text.
	err = PasswordSetter(cfg)(context.Background(), 1, "hank", "Abcdefg1")
	if err == nil || err.Error() != "用户缺少有效网关 Key，请先检查激活状态和网关配置。" {
		t.Fatalf("set own password: %v", err)
	}
	cfg.IDEEnabled = false
	if err := PasswordSetter(cfg)(context.Background(), 1, "hank", "Abcdefg1"); err == nil || err.Error() != "服务器当前未开放网页 IDE" {
		t.Fatalf("disabled: %v", err)
	}
}
