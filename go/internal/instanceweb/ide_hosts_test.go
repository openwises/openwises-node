package instanceweb

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"openwises/platform/internal/legacybrand"
)

func TestWriteIDEHosts(t *testing.T) {
	a := publicOffersApp(t)
	ctx := context.Background()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := a.Store.DB.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	read := func() []string {
		t.Helper()
		if err := a.WriteIDEHosts(ctx); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(a.PlatformOrdersDir, ideHostsName)
		raw, err := legacybrand.ReadFixture(path)
		if err != nil {
			t.Fatal(err)
		}
		if st, _ := os.Stat(path); st.Mode().Perm() != 0o600 {
			t.Fatalf("mode %v", st.Mode())
		}
		var f struct {
			SchemaVersion int      `json:"schema_version"`
			GeneratedAt   int64    `json:"generated_at"`
			Hosts         []string `json:"hosts"`
		}
		if err := json.Unmarshal(raw, &f); err != nil || f.SchemaVersion != 1 || f.GeneratedAt == 0 || f.Hosts == nil {
			t.Fatalf("file %s %v", raw, err)
		}
		return f.Hosts
	}
	if a.PlatformOrdersDir == "" {
		a.PlatformOrdersDir = t.TempDir()
	}
	exec("UPDATE plans SET ssh_access=1")
	exec("INSERT INTO users(id,username,email,status,plan_id,expires_at,password_hash,created_at) VALUES(2,'bob','','active',1,9999999999,'MOCK_HASH_123456',1)")
	exec("INSERT INTO users(id,username,email,status,plan_id,expires_at,password_hash,created_at) VALUES(3,'carol','','suspended',1,9999999999,'MOCK_HASH_123456',1)")
	exec("INSERT INTO users(id,username,email,status,plan_id,expires_at,password_hash,created_at) VALUES(4,'dave','','active',1,9999999999,'MOCK_HASH_123456',1)")
	for _, uid := range []int{2, 3, 4} {
		exec("INSERT INTO ide_access(user_id,port,pw_hash,updated_at) VALUES(?,?,'x',1)", uid, 18100+uid)
	}
	exec("INSERT INTO gateway_keys(user_id,key_name,key_id,secret_enc,updated_at) VALUES(2,'k2','id2',x'00',1)")
	exec("INSERT INTO gateway_keys(user_id,key_name,key_id,secret_enc,updated_at) VALUES(3,'k3','id3',x'00',1)")
	exec("INSERT INTO gateway_keys(user_id,key_name,key_id,secret_enc,updated_at) VALUES(4,'k4',NULL,x'00',1)")

	// No {host_label} template: an empty list (the centre removes names).
	a.Settings.IDEURLTemplate = ""
	if hosts := read(); len(hosts) != 0 {
		t.Fatalf("without template: %v", hosts)
	}
	a.Settings.IDEURLTemplate = "https://{host_label}.openwises.com"
	hosts := read()
	if len(hosts) != 1 {
		t.Fatalf("routable IDEs only (active, key present): %v", hosts)
	}
	// The label is the one the relay routes (modproxy hostLabel) and the
	// one in the user's IDE address.
	secret, err := os.ReadFile(a.Settings.SessionSecretPath())
	if err != nil || len(secret) != 32 {
		t.Fatalf("secret %v", err)
	}
	m := hmac.New(sha256.New, secret)
	m.Write([]byte(legacyIDERouteDomain + ":2"))
	if want := "ide-" + hex.EncodeToString(m.Sum(nil))[:24]; hosts[0] != want {
		t.Fatalf("label %s want %s", hosts[0], want)
	}
	u, err := a.ideURL("bob", 18102, int64(2))
	if err != nil || !strings.HasPrefix(u, "https://"+hosts[0]+".openwises.com/?folder=") {
		t.Fatalf("ide url %q %v", u, err)
	}
	raw, _ := os.ReadFile(filepath.Join(a.PlatformOrdersDir, ideHostsName))
	if strings.Contains(string(raw), "bob") || strings.Contains(string(raw), "18102") {
		t.Fatal("user data in ide-hosts.json")
	}
}
