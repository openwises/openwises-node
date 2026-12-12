//go:build linux

package ide

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"openwises/platform/internal/testsupport"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"openwises/platform/internal/codexownership"
	"openwises/platform/internal/codexprocess"
)

// Build and read this project's real launcher, but never execute it or a CLI.
func bridgeArtifact(t *testing.T) codexprocess.LauncherArtifact {
	t.Helper()
	p := filepath.Join(t.TempDir(), "openwises-codex-scoped-launcher")
	cmd := exec.Command(filepath.Join(runtime.GOROOT(), "bin", "go"), "build", "-trimpath", "-ldflags=-s -w", "-o", p, "../../cmd/codex-scoped-launcher")
	if out, e := cmd.CombinedOutput(); e != nil {
		t.Fatalf("build project artifact: %v %s", e, out)
	}
	raw, e := os.ReadFile(p)
	if e != nil {
		t.Fatal(e)
	}
	digest := sha256.Sum256(raw)
	f, e := os.Open(p)
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	a, e := codexprocess.LoadLauncherArtifact(f, hex.EncodeToString(digest[:]))
	if e != nil {
		t.Fatal(e)
	}
	return a
}

func codexBridgeFixture(t *testing.T, artifact codexprocess.LauncherArtifact) (*CodexConfigurer, *sql.DB, string, *int) {
	t.Helper()
	db, e := sql.Open("sqlite", ":memory:")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { db.Close() })
	db.SetMaxOpenConns(1)
	_, e = db.Exec(`CREATE TABLE users(id INTEGER,username TEXT,ugroup TEXT,status TEXT,expires_at INTEGER,ssh_access INTEGER,plan_id INTEGER);CREATE TABLE plans(id INTEGER,ssh_access INTEGER);CREATE TABLE gateway_keys(user_id INTEGER,key_id TEXT,secret_enc TEXT);INSERT INTO users VALUES(1,'alice','codex','active',200,1,NULL);INSERT INTO gateway_keys VALUES(1,'public-id-only','synthetic-ciphertext-owner1');`)
	if e != nil {
		t.Fatal(e)
	}
	home := testsupport.NewPrivateTemp(t)
	uid, gid := os.Getuid(), os.Getgid()
	if uid == 0 {
		uid, gid = 1000, 1000
	}
	if e = os.Chmod(home, 0700); e != nil {
		t.Fatal(e)
	}
	if e = os.Chown(home, uid, gid); e != nil {
		t.Fatal(e)
	}
	codec, e := codexownership.NewServiceMarkerCodec(bytes.Repeat([]byte{0x43}, 32))
	if e != nil {
		t.Fatal(e)
	}
	factory, e := codexprocess.New(db, &codexprocess.Options{Enabled: true, Now: func() time.Time { return time.Unix(100, 0) }})
	if e != nil {
		t.Fatal(e)
	}
	decrypts := new(int)
	c := &CodexConfigurer{DB: db, Enabled: true, Now: func() time.Time { return time.Unix(100, 0) }, GatewayPublicURL: "https://gateway.example.com", PortalOrigin: "https://gateway.example.com", Codec: codec, Factory: factory, Artifact: artifact,
		Home: func(name string) (ManagedHome, error) {
			if name != "u_alice" {
				t.Fatal("wrong managed identity")
			}
			return ManagedHome{home, uid, gid}, nil
		},
		Models: func(context.Context, int64) (CodexModelScope, error) {
			return CodexModelScope{Model: "synthetic-model", PermittedModels: []string{"synthetic-model"}, ProviderSupportsResponses: true}, nil
		},
		Decrypt: func(value string) (string, error) {
			*decrypts++
			if value != "synthetic-ciphertext-owner1" {
				t.Fatal("wrong ciphertext binding")
			}
			return "", errors.New("synthetic decrypt-stop before native actions")
		},
	}
	return c, db, home, decrypts
}

func TestCodexBridgeRefusesBeforeDecrypt(t *testing.T) {
	artifact := bridgeArtifact(t)
	for _, kind := range []string{"identity", "suspended", "expired", "group", "key", "personal-auth", "model", "missing-artifact", "missing-model-resolver"} {
		t.Run(kind, func(t *testing.T) {
			c, db, home, n := codexBridgeFixture(t, artifact)
			name := "alice"
			want := ErrConfiguration
			switch kind {
			case "identity":
				name = "other"
				want = ErrIdentity
			case "suspended":
				db.Exec(`UPDATE users SET status='suspended'`)
				want = ErrInactive
			case "expired":
				db.Exec(`UPDATE users SET expires_at=100`)
				want = ErrInactive
			case "group":
				db.Exec(`UPDATE users SET ugroup='claude'`)
			case "key":
				db.Exec(`UPDATE gateway_keys SET key_id=NULL`)
				want = ErrGateway
			case "personal-auth":
				if e := os.Mkdir(filepath.Join(home, ".codex"), 0700); e != nil {
					t.Fatal(e)
				}
				m, _ := c.Home("u_alice")
				if e := os.Chown(filepath.Join(home, ".codex"), m.UID, m.GID); e != nil {
					t.Fatal(e)
				}
				if e := os.Symlink("/not-a-real-credential", filepath.Join(home, ".codex/auth.json")); e != nil {
					t.Fatal(e)
				}
			case "model":
				c.Models = func(context.Context, int64) (CodexModelScope, error) {
					return CodexModelScope{Model: "not-permitted", PermittedModels: []string{"synthetic-model"}, ProviderSupportsResponses: true}, nil
				}
			case "missing-artifact":
				c.Artifact = codexprocess.LauncherArtifact{}
			case "missing-model-resolver":
				c.Models = nil
			}
			if e := c.ConfigureExisting(context.Background(), 1, name); !errors.Is(e, want) {
				t.Fatalf("unexpected refusal: %v, want %v", e, want)
			}
			if *n != 0 {
				t.Fatal("decrypted into refused target")
			}
			if _, e := os.Stat(filepath.Join(home, ".openwises-runtime-settings.lock")); !os.IsNotExist(e) {
				t.Fatal("preflight wrote profile lock")
			}
		})
	}
}

func TestCodexBridgeCurrentBindingAroundDecrypt(t *testing.T) {
	artifact := bridgeArtifact(t)
	for _, kind := range []string{"valid-preflight", "revoked-in-resolver", "key-changed-in-decrypt"} {
		t.Run(kind, func(t *testing.T) {
			c, db, home, n := codexBridgeFixture(t, artifact)
			want := ErrGateway
			calls := 1
			if kind == "revoked-in-resolver" {
				before := c.Models
				c.Models = func(ctx context.Context, id int64) (CodexModelScope, error) {
					if _, e := db.Exec(`UPDATE users SET status='suspended'`); e != nil {
						t.Fatal(e)
					}
					return before(ctx, id)
				}
				want = ErrInactive
				calls = 0
			}
			if kind == "key-changed-in-decrypt" {
				c.Decrypt = func(s string) (string, error) {
					*n++
					if s != "synthetic-ciphertext-owner1" {
						t.Fatal("wrong own ciphertext")
					}
					if _, e := db.Exec(`UPDATE gateway_keys SET key_id='new-public-id'`); e != nil {
						t.Fatal(e)
					}
					return "synthetic-owned-key-not-used", nil
				}
				want = ErrIdentity
			}
			if e := c.ConfigureExisting(context.Background(), 1, "alice"); !errors.Is(e, want) {
				t.Fatalf("%v, want %v", e, want)
			}
			if *n != calls {
				t.Fatal("wrong decrypt timing", *n, calls)
			}
			if _, e := os.Stat(filepath.Join(home, ".codex")); !os.IsNotExist(e) {
				t.Fatal("refused/intentional-stop bridge wrote files")
			}
		})
	}
}
