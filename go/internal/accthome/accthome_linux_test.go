//go:build linux

package accthome

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"openwises/platform/internal/runtimes"
)

const (
	testKey = "0123456789ab"
	seatA   = "u_mk_aaaaaaaaaaaa"
	seatB   = "u_mk_bbbbbbbbbbbb"
	seatC   = "u_mk_cccccccccccc"
)

type world struct {
	t      *testing.T
	m      *Manager
	home   string
	passwd map[string]Seat
	now    time.Time
}

func newWorld(t *testing.T) *world {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root (chown to seat uids)")
	}
	base := t.TempDir()
	w := &world{t: t, home: filepath.Join(base, "home"), passwd: map[string]Seat{}, now: time.Unix(1_800_000_000, 0)}
	must(t, os.Chmod(base, 0755))
	must(t, os.Mkdir(w.home, 0755))
	w.m = &Manager{HomeRoot: w.home, StateRoot: filepath.Join(base, "state"),
		Now: func() time.Time { return w.now },
		SetHome: func(_ context.Context, sys, home string) error {
			s, ok := w.passwd[sys]
			if !ok {
				return errors.New("no such user")
			}
			s.Home = home
			w.passwd[sys] = s
			return nil
		},
		Lookup: func(sys string) (Seat, bool) { s, ok := w.passwd[sys]; return s, ok },
		Log:    func(s string) { t.Log(s) }}
	return w
}

func must(t *testing.T, e error) {
	t.Helper()
	if e != nil {
		t.Fatal(e)
	}
}

// seat makes an OS account with a useradd-like private home.
func (w *world) seat(name string, uid int, created int64) Seat {
	w.t.Helper()
	h := filepath.Join(w.home, name)
	must(w.t, os.Mkdir(h, 0700))
	must(w.t, os.Lchown(h, uid, uid))
	s := Seat{SysUser: name, UID: uid, GID: uid, Home: h, CreatedAt: created}
	w.passwd[name] = s
	return s
}

func (w *world) put(s Seat, home, rel, content string, mode os.FileMode) {
	w.t.Helper()
	p := filepath.Join(home, rel)
	for d := filepath.Dir(p); d != home; d = filepath.Dir(d) {
		defer func(d string) {
			_ = os.Lchown(d, s.UID, s.GID)
		}(d)
	}
	must(w.t, os.MkdirAll(filepath.Dir(p), 0700))
	must(w.t, os.WriteFile(p, []byte(content), mode))
	must(w.t, os.Chmod(p, mode))
	must(w.t, os.Lchown(p, s.UID, s.GID))
}

func owner(t *testing.T, p string) int {
	t.Helper()
	info, e := os.Lstat(p)
	must(t, e)
	return int(info.Sys().(*syscall.Stat_t).Uid)
}

func read(t *testing.T, p string) string {
	t.Helper()
	raw, e := os.ReadFile(p)
	must(t, e)
	return string(raw)
}

func gatewayBlock(key string) string {
	return runtimes.LegacyGatewayBlockStart + "\nexport ANTHROPIC_BASE_URL=https://gw.example\nexport ANTHROPIC_API_KEY=" + key + "\n" + runtimes.LegacyGatewayBlockEnd + "\n"
}

func TestMarkersMatchTheGatewayWriter(t *testing.T) {
	if !strings.HasPrefix(runtimes.LegacyGatewayBlockStart, gatewayBlockPrefix) || runtimes.LegacyGatewayBlockPrefix != gatewayBlockPrefix || runtimes.LegacyGatewayBlockEnd != gatewayBlockEnd {
		t.Fatal("gateway block markers differ from internal/runtimes")
	}
	if len(DefaultHomeRoot+"/"+Prefix+testKey) != len(DefaultHomeRoot+"/"+seatA) {
		t.Fatal("account home path must be as long as a seat home path")
	}
}

// The whole life: a seat's home becomes the account home, a replacing seat
// gets it at once with its own managed files, an older seat keeps a private
// home, the holder's deletion parks it, the last seat's deletion removes it.
func TestAccountHomeFollowsTheAccount(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	a := w.seat(seatA, 61001, w.now.Unix()-86400*20)
	oldHome := a.Home
	w.put(a, a.Home, ".ssh/id_ed25519", "PRIVATE-USER-KEY", 0600)
	w.put(a, a.Home, ".ssh/config", "Host x\n", 0600)
	w.put(a, a.Home, ".ssh/authorized_keys", "ssh-ed25519 KEY-A desktop\n", 0600)
	w.put(a, a.Home, ".profile", "export PATH=$HOME/tools/bin:$PATH\n"+gatewayBlock("sk-seat-a")+"alias ll='ls -l'\n", 0600)
	w.put(a, a.Home, ".claude/settings.json", `{"theme":"dark","env":{"ANTHROPIC_API_KEY":"sk-seat-a","ANTHROPIC_BASE_URL":"https://gw.example","MY_VAR":"1"}}`, 0600)
	proj := ".claude/projects/" + Mangle(oldHome+"/workspace/proj")
	w.put(a, a.Home, proj+"/11111111-2222-4333-8444-555555555555.jsonl", `{"cwd":"`+oldHome+`/workspace/proj"}`+"\n", 0600)
	w.put(a, a.Home, ".claude.json", `{"projects":{"`+oldHome+`/workspace/proj":{"hasTrustDialogAccepted":true},"`+oldHome+`.other/x":{}}}`, 0600)
	w.put(a, a.Home, ".codex/sessions/2026/12/11/rollout-1.jsonl", "{}\n", 0600)
	w.put(a, a.Home, ".codex/openwises/provider.json", `{"key":"sk-seat-a"}`, 0600)
	w.put(a, a.Home, ".codex/openwises/managed.json", `{"v":1}`, 0600)
	w.put(a, a.Home, ".codex/config.toml", "model = \"a\"\n", 0600)
	w.put(a, a.Home, "tools/bin/mytool", "#!/bin/sh\n", 0755)
	w.put(a, a.Home, ".bash_history", "make test\n", 0600)
	must(t, os.Mkdir(filepath.Join(a.Home, "workspace"), 0700))
	must(t, os.Lchown(filepath.Join(a.Home, "workspace"), a.UID, a.GID))
	// a file of another owner, and a symlink that leaves the home
	w.put(Seat{UID: 61999, GID: 61999}, a.Home, "foreign.txt", "x", 0644)
	outside := filepath.Join(filepath.Dir(w.home), "outside-secret")
	must(t, os.WriteFile(outside, []byte("s"), 0600))
	must(t, os.Lchown(outside, a.UID, a.GID))
	must(t, os.Symlink(outside, filepath.Join(a.Home, "leak")))
	must(t, os.Lchown(filepath.Join(a.Home, "leak"), a.UID, a.GID))
	must(t, os.Symlink(filepath.Dir(w.home), filepath.Join(a.Home, "updir")))

	dir := w.m.Dir(testKey)
	a.CreatedAt = w.now.Unix() - 120 // a young seat, but already worked in: never "starts empty"
	res, e := w.m.Ensure(ctx, testKey, a, true, 0)
	if e != nil || !res.Adopted || !res.Holder {
		t.Fatalf("adopt: %+v %v", res, e)
	}
	if w.passwd[seatA].Home != dir || owner(t, dir) != a.UID {
		t.Fatalf("holder home %q", w.passwd[seatA].Home)
	}
	if target, _ := os.Readlink(oldHome); target != dir {
		t.Fatalf("old home path is not an alias: %q", target)
	}
	if read(t, filepath.Join(oldHome, ".ssh/id_ed25519")) != "PRIVATE-USER-KEY" {
		t.Fatal("old absolute path does not reach the key")
	}
	// Claude finds the session under the account path; the old name still resolves
	newProj := filepath.Join(dir, ".claude/projects", Mangle(dir+"/workspace/proj"))
	if info, e := os.Lstat(newProj); e != nil || !info.IsDir() {
		t.Fatalf("project folder not renamed: %v", e)
	}
	if _, e := os.Stat(filepath.Join(dir, proj, "11111111-2222-4333-8444-555555555555.jsonl")); e != nil {
		t.Fatalf("old project name does not resolve: %v", e)
	}
	if got := read(t, filepath.Join(newProj, "11111111-2222-4333-8444-555555555555.jsonl")); !strings.Contains(got, oldHome) {
		t.Fatal("transcript content must not be rewritten")
	}
	cj := read(t, filepath.Join(dir, ".claude.json"))
	if !strings.Contains(cj, `"`+dir+`/workspace/proj"`) || !strings.Contains(cj, oldHome+".other/x") {
		t.Fatalf("config paths: %s", cj)
	}
	note := read(t, filepath.Join(dir, ".claude/CLAUDE.md"))
	if !strings.Contains(note, noteBegin) || !strings.Contains(note, "has not changed") || !strings.Contains(note, "Missing: nothing") || strings.Contains(note, "sk-seat") {
		t.Fatalf("note: %s", note)
	}
	if !strings.Contains(read(t, filepath.Join(dir, ".codex/AGENTS.md")), noteBegin) {
		t.Fatal("codex note missing")
	}
	// every later pass changes nothing
	a = w.passwd[seatA]
	before := read(t, filepath.Join(dir, ".claude/CLAUDE.md"))
	if res, e = w.m.Ensure(ctx, testKey, a, true, 0); e != nil || !res.Holder || res.Adopted || res.Carried {
		t.Fatalf("second pass: %+v %v", res, e)
	}
	if read(t, filepath.Join(dir, ".claude/CLAUDE.md")) != before {
		t.Fatal("note rewritten without a change")
	}

	// seat B replaces seat A: provisioning wrote B's managed files into B's own home
	w.now = w.now.Add(time.Hour)
	b := w.seat(seatB, 61002, w.now.Unix())
	w.put(b, b.Home, ".ssh/authorized_keys", "ssh-ed25519 KEY-B desktop\n", 0600)
	w.put(b, b.Home, ".profile", "# skel\n"+gatewayBlock("sk-seat-b"), 0600)
	w.put(b, b.Home, ".codex/openwises/provider.json", `{"key":"sk-seat-b"}`, 0600)
	w.put(b, b.Home, ".codex/config.toml", "model = \"b\"\n", 0600)
	w.put(b, b.Home, ".local/bin/claude", "#!/bin/sh\n", 0755)
	res, e = w.m.Ensure(ctx, testKey, b, true, 0)
	if e != nil || !res.Carried || !res.Holder {
		t.Fatalf("handover: %+v %v", res, e)
	}
	if w.passwd[seatB].Home != dir {
		t.Fatal("new seat's home is not the account home")
	}
	if target, _ := os.Readlink(filepath.Join(w.home, seatB)); target != dir {
		t.Fatal("/home/<seat> of the new holder does not reach the account home")
	}
	if !strings.Contains(read(t, filepath.Join(w.home, seatB+OwnSuffix, ".profile")), "sk-seat-b") {
		t.Fatal("the new seat's own home was not kept aside")
	}
	for _, rel := range []string{"", ".ssh", ".ssh/id_ed25519", ".ssh/config", "tools/bin/mytool", ".bash_history", ".claude/projects", ".codex/sessions/2026/12/11/rollout-1.jsonl", "leak", "workspace"} {
		if owner(t, filepath.Join(dir, rel)) != b.UID {
			t.Errorf("%q not owned by the new seat", rel)
		}
	}
	if owner(t, filepath.Join(dir, "foreign.txt")) != 61999 || owner(t, outside) != a.UID {
		t.Fatal("re-owned something that was not the previous holder's, or followed a symlink")
	}
	if info, _ := os.Stat(filepath.Join(dir, ".ssh/id_ed25519")); info.Mode().Perm() != 0600 {
		t.Fatal("key mode changed")
	}
	if info, _ := os.Stat(dir); info.Mode().Perm() != 0700 {
		t.Fatal("account home not 0700")
	}
	if got := read(t, filepath.Join(dir, ".ssh/authorized_keys")); got != "ssh-ed25519 KEY-B desktop\n" {
		t.Fatalf("authorized_keys: %q", got)
	}
	prof := read(t, filepath.Join(dir, ".profile"))
	if strings.Contains(prof, "sk-seat-a") || !strings.Contains(prof, "sk-seat-b") || !strings.Contains(prof, "tools/bin") || !strings.Contains(prof, "alias ll") || strings.Count(prof, gatewayBlockEnd) != 1 {
		t.Fatalf("profile: %s", prof)
	}
	var settings map[string]any
	must(t, json.Unmarshal([]byte(read(t, filepath.Join(dir, ".claude/settings.json"))), &settings))
	env := settings["env"].(map[string]any)
	if settings["theme"] != "dark" || env["MY_VAR"] != "1" || env["ANTHROPIC_API_KEY"] != nil || env["ANTHROPIC_BASE_URL"] != nil {
		t.Fatalf("settings: %v", settings)
	}
	// Codex: the provider file is the new seat's, the old seat's marker is gone, the account's config stays, a missing shim is seeded
	if got := read(t, filepath.Join(dir, ".codex/openwises/provider.json")); got != `{"key":"sk-seat-b"}` || owner(t, filepath.Join(dir, ".codex/openwises/provider.json")) != b.UID {
		t.Fatalf("provider.json: %s", got)
	}
	if _, e := os.Stat(filepath.Join(dir, ".codex/openwises/managed.json")); e == nil {
		t.Fatal("old seat's Codex marker stayed")
	}
	if read(t, filepath.Join(dir, ".codex/config.toml")) != "model = \"a\"\n" {
		t.Fatal("the account's Codex config was replaced")
	}
	if info, e := os.Stat(filepath.Join(dir, ".local/bin/claude")); e != nil || info.Mode().Perm() != 0755 || owner(t, filepath.Join(dir, ".local/bin")) != b.UID {
		t.Fatalf("shim not seeded: %v", e)
	}
	// the previous holder is back in a private home with its own managed files
	aNow := w.passwd[seatA]
	if aNow.Home != oldHome+OwnSuffix || owner(t, aNow.Home) != a.UID {
		t.Fatalf("previous holder home %q", aNow.Home)
	}
	if read(t, filepath.Join(aNow.Home, ".codex/openwises/provider.json")) != `{"key":"sk-seat-a"}` {
		t.Fatal("previous holder lost its Codex provider file")
	}
	if read(t, filepath.Join(aNow.Home, ".ssh/authorized_keys")) != "ssh-ed25519 KEY-A desktop\n" || !strings.Contains(read(t, filepath.Join(aNow.Home, ".profile")), "sk-seat-a") {
		t.Fatal("previous holder lost its managed files")
	}
	if _, e := os.Stat(filepath.Join(aNow.Home, ".ssh/id_ed25519")); e == nil {
		t.Fatal("user key copied into the private home")
	}
	note = read(t, filepath.Join(dir, ".claude/CLAUDE.md"))
	if !strings.Contains(note, "moved with the account to this seat") || strings.Count(note, noteBegin) != 1 {
		t.Fatalf("note after handover: %s", note)
	}
	var envFile Environment
	must(t, json.Unmarshal([]byte(read(t, filepath.Join(dir, EnvironmentFile))), &envFile))
	if !envFile.Holder || envFile.Fresh || envFile.CarriedFrom != seatA || envFile.AccountHome != dir || len(envFile.Missing) != 0 {
		t.Fatalf("environment.json: %+v", envFile)
	}
	// the old seat, still active next to the newer one: private, told so
	res, e = w.m.Ensure(ctx, testKey, aNow, false, 0)
	if e != nil || !res.Private || res.Holder {
		t.Fatalf("older seat: %+v %v", res, e)
	}
	if !strings.Contains(read(t, filepath.Join(aNow.Home, ".claude/CLAUDE.md")), "another seat of the same account") {
		t.Fatal("older seat's note")
	}
	// usage: the user's files count; the workspace, node-installed IDE files and caches do not
	base := TreeBytes(dir)
	for _, rel := range []string{"workspace/big", ".local/share/code-server/extensions/x/big", ".vscode-server/big", ".cache/big"} {
		w.put(w.passwd[seatB], dir, rel, strings.Repeat("x", 5000), 0600)
	}
	w.put(w.passwd[seatB], dir, "go/pkg/big", strings.Repeat("x", 3000), 0600)
	if n := TreeBytes(dir); n != base+3000 {
		t.Fatalf("usage %d, want %d", n, base+3000)
	}
	if n := w.m.Usage(testKey); n <= 0 || n >= 5000+base {
		t.Fatalf("usage %d", n)
	}

	// seat B's OS account is deleted: the account home is parked, B gets a private home back
	home, e := w.m.Park(ctx, testKey, w.passwd[seatB])
	if e != nil || home != filepath.Join(w.home, seatB+OwnSuffix) || w.passwd[seatB].Home != home {
		t.Fatalf("park: %q %v", home, e)
	}
	if _, e := os.Lstat(filepath.Join(w.home, seatB)); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("the deleted seat's symlink stayed")
	}
	if target, _ := os.Readlink(oldHome); target != dir {
		t.Fatal("the adopted seat's old path must stay")
	}
	if owner(t, dir) != 0 {
		t.Fatal("parked home must belong to root")
	}
	delete(w.passwd, seatB)
	// a later seat of the same account takes the parked home (the dead uid is mapped)
	w.now = w.now.Add(time.Hour)
	c := w.seat(seatC, 61003, w.now.Unix())
	if res, e = w.m.Ensure(ctx, testKey, c, true, 0); e != nil || !res.Carried {
		t.Fatalf("from parked: %+v %v", res, e)
	}
	if owner(t, filepath.Join(dir, ".ssh/id_ed25519")) != c.UID || owner(t, dir) != c.UID {
		t.Fatal("parked home not re-owned")
	}
	if _, e := os.Stat(filepath.Join(dir, ".ssh/authorized_keys")); e == nil {
		t.Fatal("previous seat's authorized_keys stayed for a seat without one")
	}
	// the last seat left the node
	if e = w.m.Release(testKey); e != nil {
		t.Fatal(e)
	}
	for _, p := range []string{dir, oldHome, filepath.Join(w.home, seatC), w.m.statePath(testKey)} {
		if _, e := os.Lstat(p); !errors.Is(e, os.ErrNotExist) {
			t.Errorf("%s left after release", p)
		}
	}
}

func TestAdoptionResumesAfterACrash(t *testing.T) {
	w := newWorld(t)
	a := w.seat(seatA, 61001, 0)
	w.put(a, a.Home, "f", "1", 0600)
	dir := w.m.Dir(testKey)
	must(t, os.MkdirAll(w.m.stateRoot(), 0700))
	must(t, w.m.save(&State{Schema: 1, Key: testKey, Phase: "adopting", Holder: seatA, OwnerUID: a.UID, OwnerGID: a.GID, Since: 1}))
	must(t, os.Rename(a.Home, dir)) // crashed right after the rename
	res, e := w.m.Ensure(context.Background(), testKey, a, true, 0)
	if e != nil || !res.Adopted || w.passwd[seatA].Home != dir {
		t.Fatalf("%+v %v", res, e)
	}
	if target, _ := os.Readlink(a.Home); target != dir {
		t.Fatal("alias missing")
	}
	st, _ := w.m.Load(testKey)
	if st.Phase != "" {
		t.Fatal("phase not cleared")
	}
}

func TestRefusals(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	a := w.seat(seatA, 61001, 0)
	// a directory this package did not make is never taken
	must(t, os.Mkdir(w.m.Dir(testKey), 0700))
	if _, e := w.m.Ensure(ctx, testKey, a, true, 0); !errors.Is(e, ErrUnsafe) {
		t.Fatalf("foreign dir: %v", e)
	}
	must(t, os.Remove(w.m.Dir(testKey)))
	for _, bad := range []Seat{{SysUser: "u_alice", UID: 1, GID: 1}, {SysUser: seatA, UID: 0, GID: 0}} {
		if _, e := w.m.Ensure(ctx, testKey, bad, true, 0); !errors.Is(e, ErrKey) {
			t.Fatalf("%+v: %v", bad, e)
		}
	}
	if _, e := w.m.Ensure(ctx, "../etc", a, true, 0); !errors.Is(e, ErrKey) {
		t.Fatal(e)
	}
	// a seat home that is a symlink is not adopted
	b := Seat{SysUser: seatB, UID: 61002, GID: 61002, Home: filepath.Join(w.home, seatB)}
	must(t, os.Symlink("/etc", b.Home))
	if _, e := w.m.Ensure(ctx, testKey, b, true, 0); !errors.Is(e, ErrUnsafe) {
		t.Fatalf("symlink home: %v", e)
	}
	// group-writable /home: refused
	must(t, os.Chmod(w.home, 0777))
	if _, e := w.m.Ensure(ctx, testKey, a, true, 0); !errors.Is(e, ErrUnsafe) {
		t.Fatalf("writable root: %v", e)
	}
	must(t, os.Chmod(w.home, 0755))
	// first adoption of a brand-new seat with older seat homes on the node: said in the note
	a.CreatedAt = w.now.Unix() - 60
	res, e := w.m.Ensure(ctx, testKey, a, true, 2)
	if e != nil || !res.Adopted {
		t.Fatal(e)
	}
	note := read(t, filepath.Join(w.m.Dir(testKey), ".claude/CLAUDE.md"))
	if !strings.Contains(note, "were not merged") || !strings.Contains(note, "starts empty") {
		t.Fatalf("note: %s", note)
	}
	// once those older homes are gone, the note stops saying so
	if _, e = w.m.Ensure(ctx, testKey, w.passwd[seatA], true, 0); e != nil {
		t.Fatal(e)
	}
	if note = read(t, filepath.Join(w.m.Dir(testKey), ".claude/CLAUDE.md")); strings.Contains(note, "were not merged") || !strings.Contains(note, "Missing: nothing") {
		t.Fatalf("note after the older homes left: %s", note)
	}
	// not the newest, but still the holder (the newer seat's pass has not run): left alone
	if res, e = w.m.Ensure(ctx, testKey, w.passwd[seatA], false, 0); e != nil || !res.Holder {
		t.Fatalf("%+v %v", res, e)
	}
}

func TestManagedFilesNeverThroughASymlink(t *testing.T) {
	w := newWorld(t)
	a := w.seat(seatA, 61001, 0)
	victim := filepath.Join(filepath.Dir(w.home), "victim")
	must(t, os.Mkdir(victim, 0700))
	must(t, os.Symlink(victim, filepath.Join(a.Home, ".ssh")))
	e := writeManaged(a.Home, managed{authorizedKeys: []byte("k\n")}, a.UID, a.GID)
	if e == nil {
		t.Fatal("wrote through a .ssh symlink that leaves the home")
	}
	if _, e := os.Stat(filepath.Join(victim, "authorized_keys")); e == nil {
		t.Fatal("file created outside the home")
	}
}

func TestPasswdHomeEdit(t *testing.T) {
	d := t.TempDir()
	p := filepath.Join(d, "passwd")
	body := "root:x:0:0:root:/root:/bin/bash\n" + seatA + ":x:1001:1001::/home/" + seatA + ":/bin/bash\n" + seatB + ":x:1002:1002:,,,:/home/" + seatB + ":/bin/bash\n"
	must(t, os.WriteFile(p, []byte(body), 0644))
	if e := SetPasswdHome(context.Background(), nil, p, seatA, "/home/owah_"+testKey); e != nil {
		t.Fatal(e)
	}
	want := strings.Replace(body, "/home/"+seatA+":", "/home/owah_"+testKey+":", 1)
	if got := read(t, p); got != want {
		t.Fatalf("passwd:\n%s", got)
	}
	if info, _ := os.Stat(p); info.Mode().Perm() != 0644 {
		t.Fatal("mode")
	}
	if read(t, p+"-") != body {
		t.Fatal("backup")
	}
	for _, bad := range [][2]string{{"u_mk_dddddddddddd", "/home/x"}, {seatA, "/home/a:b"}, {seatA, "relative"}, {"root", "/home/x"}} {
		if e := SetPasswdHome(context.Background(), nil, p, bad[0], bad[1]); e == nil {
			t.Errorf("%v accepted", bad)
		}
	}
	if read(t, p) != want {
		t.Fatal("a refused edit changed the file")
	}
}

func TestSmallHelpers(t *testing.T) {
	if Mangle("/home/u_mk_0a/workspace/My Proj.x") != "-home-u-mk-0a-workspace-My-Proj-x" {
		t.Fatal(Mangle("/home/u_mk_0a/workspace/My Proj.x"))
	}
	got := replacePath([]byte(`"/home/aa/x" /home/aa.own /home/aab /home/aa`), []byte("/home/aa"), []byte("/home/bb"))
	if string(got) != `"/home/bb/x" /home/aa.own /home/aab /home/bb` {
		t.Fatal(string(got))
	}
	rest, block := splitGatewayBlock([]byte("a\n" + gatewayBlock("k") + "b\n"))
	if string(rest) != "a\nb\n" || !bytes.Equal(block, []byte(gatewayBlock("k"))) {
		t.Fatalf("%q %q", rest, block)
	}
	// an unfinished block is not cut
	raw := []byte("a\n" + runtimes.LegacyGatewayBlockStart + "\nexport X=1\n")
	if rest, block = splitGatewayBlock(raw); block != nil || !bytes.Equal(rest, raw) {
		t.Fatal("cut an unfinished block")
	}
	if !IsAccountHome("", "/home/owah_"+testKey) || IsAccountHome("", "/home/owah_xyz") || IsAccountHome("", "/srv/owah_"+testKey) {
		t.Fatal("IsAccountHome")
	}
	merged := mergeNote([]byte("# mine\n"), NoteText(Seat{SysUser: seatA}, nil, "/home/owah_"+testKey))
	again := mergeNote(merged, NoteText(Seat{SysUser: seatA}, &State{Since: 1, Fresh: true}, "/home/owah_"+testKey))
	if !strings.HasPrefix(string(again), "# mine\n\n"+noteBegin) || strings.Count(string(again), noteBegin) != 1 || !strings.Contains(string(again), "starts empty") {
		t.Fatalf("%s", again)
	}
}
