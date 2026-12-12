//go:build linux

package ide

import (
	"context"
	"database/sql"
	_ "modernc.org/sqlite"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func configFixture(t *testing.T) (*ClaudeConfigurer, *sql.DB, string, *int) {
	t.Helper()
	db, e := sql.Open("sqlite", ":memory:")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { db.Close() })
	db.SetMaxOpenConns(1)
	_, e = db.Exec(`CREATE TABLE users(id INTEGER,username TEXT,ugroup TEXT,status TEXT,expires_at INTEGER,ssh_access INTEGER,plan_id INTEGER);CREATE TABLE plans(id INTEGER,ssh_access INTEGER);CREATE TABLE gateway_keys(user_id INTEGER,key_id TEXT,secret_enc TEXT);INSERT INTO users VALUES(1,'alice','claude','active',200,1,NULL);INSERT INTO gateway_keys VALUES(1,'public-id-only','synthetic-ciphertext-owner1');`)
	if e != nil {
		t.Fatal(e)
	}
	root := t.TempDir()
	if e = os.Chmod(root, 0700); e != nil {
		t.Fatal(e)
	}
	n := new(int)
	c := &ClaudeConfigurer{DB: db, Enabled: true, Now: func() time.Time { return time.Unix(100, 0) }, GatewayPublicURL: "https://gateway.example.invalid/", Home: func(sys string) (ManagedHome, error) {
		if sys != "u_alice" {
			t.Fatal(sys)
		}
		return ManagedHome{root, os.Getuid(), os.Getgid()}, nil
	}, Decrypt: func(enc string) (string, error) {
		*n++
		if enc != "synthetic-ciphertext-owner1" {
			t.Fatal(enc)
		}
		return "synthetic-own-key-" + strings.Repeat("Q", 24), nil
	}}
	return c, db, root, n
}
func TestOwnAccountSQLToManagedProfile(t *testing.T) {
	c, _, root, n := configFixture(t)
	if e := c.ConfigureExisting(context.Background(), 1, "alice"); e != nil {
		t.Fatal(e)
	}
	if *n != 1 {
		t.Fatal(*n)
	}
	for _, rel := range []string{".claude.json", ".local/share/code-server/User/settings.json", ".claude/settings.json", ".local/share/code-server/Machine/settings.json"} {
		info, e := os.Stat(filepath.Join(root, rel))
		if e != nil || info.Mode().Perm() != 0600 {
			t.Fatal(rel, info, e)
		}
	}
	raw, e := os.ReadFile(filepath.Join(root, ".claude/settings.json"))
	if e != nil || !strings.Contains(string(raw), "synthetic-own-key-") || !strings.Contains(string(raw), "https://gateway.example.invalid") {
		t.Fatal("missing own configuration", e)
	}
}
func TestPathIdentityAndAccessRefuseBeforeDecrypt(t *testing.T) {
	for _, which := range []string{"name", "suspended", "expired", "gateway", "path"} {
		t.Run(which, func(t *testing.T) {
			c, db, root, n := configFixture(t)
			name := "alice"
			switch which {
			case "name":
				name = "other"
			case "suspended":
				db.Exec(`UPDATE users SET status='suspended'`)
			case "expired":
				db.Exec(`UPDATE users SET expires_at=100`)
			case "gateway":
				db.Exec(`UPDATE gateway_keys SET key_id=NULL`)
			case "path":
				if e := os.MkdirAll(filepath.Join(root, ".local"), 0700); e != nil {
					t.Fatal(e)
				}
				if e := os.Symlink(t.TempDir(), filepath.Join(root, ".claude")); e != nil {
					t.Fatal(e)
				}
			}
			if e := c.ConfigureExisting(context.Background(), 1, name); e == nil {
				t.Fatal("unexpected configuration")
			}
			if *n != 0 {
				t.Fatal("decrypted before preflight", *n)
			}
		})
	}
}
func TestGroupConfigurerRequiresEveryApplicableAdapterBeforeWrites(t *testing.T) {
	_, db, _, _ := configFixture(t)
	db.Exec(`UPDATE users SET ugroup='all'`)
	calls := 0
	f := configureFunc(func(context.Context, int64, string) error { calls++; return nil })
	g := &GroupConfigurer{DB: db, Claude: f}
	if e := g.ConfigureExisting(context.Background(), 1, "alice"); e == nil || calls != 0 {
		t.Fatal(e, calls)
	}
	g.Codex = f
	if e := g.ConfigureExisting(context.Background(), 1, "alice"); e != nil || calls != 2 {
		t.Fatal(e, calls)
	}
}
