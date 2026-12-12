//go:build linux

package codexprocess

import (
	"bufio"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	_ "modernc.org/sqlite"
)

// The copied test ELF is an inert fixture, never an actual Codex/IDE/client.
// Production's immutable approved digest cannot select this ELF. No helper flag,
// credential or extra executable path is added to production argv/environment.
func init() {
	if len(os.Args) != 4 || os.Args[1] != "app-server" || os.Args[2] != "--strict-config" || os.Args[3] != "--stdio" {
		return
	}
	input := bufio.NewScanner(os.Stdin)
	for input.Scan() {
		var r map[string]json.RawMessage
		if json.Unmarshal(input.Bytes(), &r) != nil {
			os.Exit(71)
		}
		var method string
		json.Unmarshal(r["method"], &method)
		if method == "initialized" {
			continue
		}
		result := map[string]any{"userAgent": "inert-Go-test-fixture"}
		if method == "config/read" {
			cwd, _ := os.Getwd()
			result = map[string]any{"config": map[string]any{"fixtureUID": os.Geteuid(), "fixtureGID": os.Getegid(), "fixtureCWD": cwd, "fixtureArgs": os.Args[1:], "fixtureEnv": os.Environ()}, "layers": []any{map[string]any{"name": map[string]any{"type": "user"}, "version": "inert-version-1"}}}
		}
		if method == "config/batchWrite" {
			result = map[string]any{"status": "ok", "version": "inert-version-2"}
		}
		out, _ := json.Marshal(map[string]any{"id": json.RawMessage(r["id"]), "result": result})
		fmt.Fprintln(os.Stdout, string(out))
	}
	if strings.Contains(filepath.Base(os.Getenv("HOME")), "ignore-eof") {
		for {
			time.Sleep(time.Hour)
		}
	}
	os.Exit(0)
}

func processFixture(t *testing.T, mode string) (*Factory, *sql.DB, string, string) {
	t.Helper()
	home, e := os.MkdirTemp("/tmp", "openwises-codexprocess-"+mode+"-")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { os.RemoveAll(home) })
	uid, gid := uint32(os.Geteuid()), uint32(os.Getegid())
	if uid == 0 {
		uid = 65533
		gid = 65533
	}
	ext := filepath.Join(home, ".local/share/code-server/extensions")
	relative := "openai.chatgpt-" + ExtensionVersion
	for _, d := range []string{home, filepath.Join(home, "workspace"), filepath.Join(home, ".codex"), filepath.Join(ext, relative, "bin/linux-x86_64")} {
		if e = os.MkdirAll(d, 0700); e != nil {
			t.Fatal(e)
		}
	}
	registry := `[{"identifier":{"id":"openai.chatgpt"},"version":"` + ExtensionVersion + `","relativeLocation":"` + relative + `","metadata":{"pinned":true}}]`
	if e = os.WriteFile(filepath.Join(ext, "extensions.json"), []byte(registry), 0600); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(filepath.Join(ext, relative, "package.json"), []byte(`{"publisher":"OpenAI","name":"chatgpt","version":"`+ExtensionVersion+`"}`), 0600); e != nil {
		t.Fatal(e)
	}
	executable, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	raw, e := os.ReadFile(executable)
	if e != nil {
		t.Fatal(e)
	}
	binary := filepath.Join(ext, relative, "bin/linux-x86_64/codex")
	if e = os.WriteFile(binary, raw, 0700); e != nil {
		t.Fatal(e)
	}
	digest := sha256.Sum256(raw)
	if e = filepath.WalkDir(home, func(p string, d os.DirEntry, e error) error {
		if e != nil {
			return e
		}
		return os.Chown(p, int(uid), int(gid))
	}); e != nil {
		t.Fatal(e)
	}
	db, e := sql.Open("sqlite", ":memory:")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { db.Close() })
	db.SetMaxOpenConns(1)
	_, e = db.Exec(`CREATE TABLE users(id INTEGER PRIMARY KEY,username TEXT,status TEXT,ugroup TEXT,expires_at INTEGER,ssh_access INTEGER,plan_id INTEGER);CREATE TABLE plans(id INTEGER PRIMARY KEY,ssh_access INTEGER);CREATE TABLE gateway_keys(user_id INTEGER,key_id TEXT);INSERT INTO users VALUES(1,'alice','active','codex',200,1,NULL);INSERT INTO gateway_keys VALUES(1,'synthetic-public-id');`)
	if e != nil {
		t.Fatal(e)
	}
	f, e := New(db, &Options{Enabled: true, Now: func() time.Time { return time.Unix(100, 0) }})
	if e != nil {
		t.Fatal(e)
	}
	//Private test-only fixture substitutions, not production constructor inputs.
	f.digest = hex.EncodeToString(digest[:])
	f.lookup = func(name string) (osAccount, error) {
		if name != "u_alice" {
			return osAccount{}, ErrIdentity
		}
		return osAccount{home, uid, gid}, nil
	}
	f.grace = 40 * time.Millisecond
	return f, db, home, binary
}
func TestActualCheckedInertProcessToNativeRPC(t *testing.T) {
	f, _, home, _ := processFixture(t, "normal")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	client, identity, e := f.StartClient(ctx, 1)
	if e != nil {
		t.Fatal(e)
	}
	defer client.Close()
	if identity.AccountID() != 1 || identity.Home() != home || identity.SystemUser() != "u_alice" || identity.UID() == 0 || identity.BinaryInode() == 0 {
		t.Fatal("missing observed process binding")
	}
	s, e := client.ReadConfig(ctx)
	if e != nil {
		t.Fatal(e)
	}
	var observed struct {
		Config struct {
			FixtureUID, FixtureGID  int
			FixtureCWD              string
			FixtureArgs, FixtureEnv []string
		}
	}
	if json.Unmarshal(s.RawJSON(), &observed) != nil || uint32(observed.Config.FixtureUID) != identity.UID() || uint32(observed.Config.FixtureGID) != identity.GID() || observed.Config.FixtureCWD != identity.Workspace() {
		t.Fatal("real subprocess UID/cwd mismatch")
	}
	if strings.Join(observed.Config.FixtureArgs, " ") != "app-server --strict-config --stdio" {
		t.Fatal("unexpected child argv")
	}
	env := observed.Config.FixtureEnv
	if len(env) != 4 {
		t.Fatal("inherited service environment")
	}
	for _, pair := range env {
		if !strings.HasPrefix(pair, "HOME=") && !strings.HasPrefix(pair, "CODEX_HOME=") && pair != "PATH=/usr/bin:/bin" && pair != "LANG=C.UTF-8" {
			t.Fatal("unapproved environment entry")
		}
	}
	if e = client.Close(); e != nil {
		t.Fatal(e)
	}
}
func TestFactoryDeniesBeforeProcessAcquisition(t *testing.T) {
	t.Run("OFF", func(t *testing.T) {
		f, _ := New(nil, nil)
		f.lookup = func(string) (osAccount, error) { t.Fatal("OFF resolved OS account"); return osAccount{}, nil }
		if _, e := f.Start(context.Background(), 1); !errors.Is(e, ErrDisabled) {
			t.Fatal(e)
		}
	})
	for _, name := range []string{"suspended", "expired", "SSH", "key", "group", "rootUID", "wrongOwner", "homeLink", "binaryLink", "wrongDigest", "unpin", "personalAuth"} {
		t.Run(name, func(t *testing.T) {
			f, db, home, binary := processFixture(t, "negative")
			var query string
			switch name {
			case "suspended":
				query = `UPDATE users SET status='suspended'`
			case "expired":
				query = `UPDATE users SET expires_at=100`
			case "SSH":
				query = `UPDATE users SET ssh_access=0`
			case "key":
				query = `UPDATE gateway_keys SET key_id=' '`
			case "group":
				query = `UPDATE users SET ugroup='claude'`
			case "rootUID":
				old := f.lookup
				f.lookup = func(n string) (osAccount, error) { u, e := old(n); u.uid = 0; return u, e }
			case "wrongOwner":
				if e := os.Chown(binary, int(os.Geteuid()), int(os.Getegid())); e != nil {
					t.Fatal(e)
				}
				if os.Geteuid() != 0 {
					if e := os.Chmod(binary, 0777); e != nil {
						t.Fatal(e)
					}
				}
			case "homeLink":
				link := home + "-link"
				if e := os.Symlink(home, link); e != nil {
					t.Fatal(e)
				}
				t.Cleanup(func() { os.Remove(link) })
				old := f.lookup
				f.lookup = func(n string) (osAccount, error) { u, e := old(n); u.home = link; return u, e }
			case "binaryLink":
				saved := binary + ".saved"
				if e := os.Rename(binary, saved); e != nil {
					t.Fatal(e)
				}
				if e := os.Symlink(saved, binary); e != nil {
					t.Fatal(e)
				}
			case "wrongDigest":
				f.digest = ApprovedNativeSHA256
			case "unpin":
				p := filepath.Join(home, ".local/share/code-server/extensions/extensions.json")
				raw, e := os.ReadFile(p)
				if e != nil {
					t.Fatal(e)
				}
				if e = os.WriteFile(p, []byte(strings.Replace(string(raw), `"pinned":true`, `"pinned":false`, 1)), 0600); e != nil {
					t.Fatal(e)
				}
			case "personalAuth":
				if e := os.WriteFile(filepath.Join(home, ".codex/auth.json"), []byte(`{"synthetic":"not-read"}`), 0600); e != nil {
					t.Fatal(e)
				}
			}
			if query != "" {
				if _, e := db.Exec(query); e != nil {
					t.Fatal(e)
				}
			}
			process, e := f.Start(context.Background(), 1)
			if e == nil || process != nil {
				if process != nil {
					process.Close()
				}
				t.Fatal("invalid acquisition succeeded")
			}
		})
	}
}
func TestOwnedLifetimeCloseAndCancellationReap(t *testing.T) {
	for _, mode := range []string{"ignore-eof", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			f, _, _, _ := processFixture(t, mode)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			p, e := f.Start(ctx, 1)
			if e != nil {
				t.Fatal(e)
			}
			if mode == "cancel" {
				cancel()
				select {
				case <-p.done:
				case <-time.After(2 * time.Second):
					t.Fatal("canceled process was not reaped")
				}
			}
			start := time.Now()
			if e = p.Close(); e != nil {
				t.Fatal(e)
			}
			if time.Since(start) > 2*time.Second {
				t.Fatal("unbounded close")
			}
			select {
			case <-p.done:
			default:
				t.Fatal("Close did not confirm Wait")
			}
			if _, e = p.Read(make([]byte, 1)); e == nil {
				t.Fatal("stdout remained open")
			}
			for _, v := range []any{p, *p, p.Identity()} {
				if strings.Contains(fmt.Sprintf("%v %+v %#v", v, v, v), "openwises-codexprocess-") {
					t.Fatal("implicit formatting exposed runtime paths")
				}
			}
		})
	}
}
