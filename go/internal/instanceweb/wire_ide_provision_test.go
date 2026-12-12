package instanceweb

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestUsrSetIDEProvision(t *testing.T) {
	dir := t.TempDir()
	data, cfg := filepath.Join(dir, "data"), filepath.Join(dir, "cfg")
	os.MkdirAll(data, 0o700)
	os.MkdirAll(cfg, 0o700)
	env := map[string]string{"PLATFORM_DATA_DIR": data, "PLATFORM_CONFIG_DIR": cfg, "PLATFORM_IDE_ENABLED": "1",
		"PLATFORM_BASE_URL": "https://node.example.invalid", "PLATFORM_GATEWAY_URL": "https://gw.example.invalid"}
	s, err := LoadSettings(func(k string) string { return env[k] }, dir)
	if err != nil {
		t.Fatal(err)
	}
	a, err := New(Options{Settings: s})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { UsrForget(a); a.Store.Close() })

	UsrSetIDEProvision(a, nil) // nil: unchanged (unwired host)
	if _, err := a.usrHost().ProvisionIDE(context.Background(), 1, "alice", "admin"); err == nil {
		t.Fatal("unwired host provisioned")
	}
	var gotActor string
	fail := false
	UsrSetIDEProvision(a, func(_ context.Context, uid int64, username, actor string) (int64, bool, error) {
		gotActor = actor
		if fail {
			return 0, false, IdeErr("refused")
		}
		return 18101, true, nil
	})
	info, err := a.usrHost().ProvisionIDE(context.Background(), 1, "alice", "")
	if err != nil || gotActor != "system" || info["existing"] != true || info["temp_password"] != nil || !strings.Contains(pyStr(info["url"]), "18101") {
		t.Fatal("provision through job", info, err, gotActor)
	}
	fail = true
	if _, err := a.usrHost().ProvisionIDE(context.Background(), 1, "alice", "admin"); err == nil || !ideIsKind(err, "IdeError") || gotActor != "admin" {
		t.Fatal("job refusal lost", err)
	}
}
