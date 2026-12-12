package nodeinstall

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// start.sh --remove (owner 2026-11-22, a029's Debian 12 finding): refuses
// while the node is still connected, then removes the Linux host update
// files as well as the container, its volume and the node images. Runs
// the served script with a fake docker and systemctl; host paths go under
// OPENWISES_TEST_ROOT.
func TestStartRemove(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("linux host paths")
	}
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh")
	}
	s, _, _ := newService(t)
	s.ReleaseDir = t.TempDir()
	os.WriteFile(filepath.Join(s.ReleaseDir, "node.sh"), []byte("#!/bin/sh\n"), 0o644)
	os.WriteFile(filepath.Join(s.ReleaseDir, "latest.json"), []byte(`{"version":"1.0.14","bundles":{"amd64":{}}}`), 0o644)
	script := s.HostScript(StartUnixName)
	if script == nil {
		t.Fatal("start.sh not served")
	}
	dir := t.TempDir()
	sh := filepath.Join(dir, "ow-start.sh")
	os.WriteFile(sh, script, 0o644)
	bin := filepath.Join(dir, "bin")
	os.Mkdir(bin, 0o755)
	log := filepath.Join(dir, "calls.log")
	os.WriteFile(filepath.Join(bin, "docker"), []byte(`#!/bin/sh
echo "docker $*" >> "$CALLS"
case "$1 $2" in
  "container inspect") [ "$3" = -f ] && { [ "$FAKE_LIVE" = 1 ] && echo true || echo false; }; exit 0 ;;
  "volume inspect") exit 0 ;;
  "image ls") printf 'openwises-node:1.0.13\nopenwises-node:1.0.14\nother:1\n'; exit 0 ;;
esac
[ "$1" = exec ] && { echo live; exit 0; }
exit 0
`), 0o755)
	os.WriteFile(filepath.Join(bin, "systemctl"), []byte("#!/bin/sh\necho \"systemctl $*\" >> \"$CALLS\"\nexit 0\n"), 0o755)
	root := filepath.Join(dir, "host")
	files := []string{"etc/systemd/system/openwises-node-update.timer", "etc/systemd/system/openwises-node-update-now.path",
		"etc/systemd/system/timers.target.wants/openwises-node-update.timer", "usr/local/lib/openwises/node-update/node.sh",
		"var/cache/openwises-node/node.tar", "var/lib/openwises-node-update/update.log", "etc/systemd/system/other.service"}
	for _, f := range files {
		os.MkdirAll(filepath.Dir(filepath.Join(root, f)), 0o755)
		os.WriteFile(filepath.Join(root, f), []byte("x"), 0o644)
	}
	run := func(live string) string {
		os.Remove(log)
		cmd := exec.Command("sh", sh, "--remove", "--yes")
		cmd.Env = []string{"PATH=" + bin + ":/usr/bin:/bin", "CALLS=" + log, "OPENWISES_TEST_ROOT=" + root, "FAKE_LIVE=" + live, "HOME=" + dir}
		out, _ := cmd.CombinedOutput()
		calls, _ := os.ReadFile(log)
		return string(out) + "\n--calls--\n" + string(calls)
	}
	// Still connected: nothing is removed.
	out := run("1")
	if !strings.Contains(out, "still connected") || strings.Contains(out, "docker rm -f") || strings.Contains(out, "volume rm") {
		t.Fatalf("live node removed: %s", out)
	}
	if _, err := os.Stat(filepath.Join(root, "usr/local/lib/openwises")); err != nil {
		t.Fatal("host files removed while still connected")
	}
	// Removed under My nodes: host files, container, volume and images go.
	out = run("0")
	for _, want := range []string{"systemctl disable --now openwises-node-update.timer openwises-node-update-now.path", "systemctl daemon-reload",
		"docker rm -f openwises-node", "docker volume rm openwises-node", "docker image rm openwises-node:1.0.13", "docker image rm openwises-node:1.0.14",
		"✓ removed /usr/local/lib/openwises", "✓ removed /var/cache/openwises-node", "✓ removed /etc/systemd/system/openwises-node-update.timer"} {
		if !strings.Contains(out, want) {
			t.Fatalf("remove lacks %q: %s", want, out)
		}
	}
	if strings.Contains(out, "image rm other:1") {
		t.Fatal("removed another image")
	}
	for _, f := range files[:6] {
		if _, err := os.Stat(filepath.Join(root, f)); err == nil {
			t.Fatalf("%s left behind", f)
		}
	}
	if _, err := os.Stat(filepath.Join(root, "etc/systemd/system/other.service")); err != nil {
		t.Fatal("removed an unrelated unit")
	}
}
